/* ═════════════════════════════════════════════════════════════
   MESHCHAT — meshchat.js  (formerly script.js)
   Core client: `state`, WebSocket/relay plumbing, the protocol
   handlers (messages, migrate, burn, calls, data sessions,
   sync/backup), and the crypto functions that reach into `state`
   directly (decryptMessage, signBlob — see lib.js for their
   stateless counterparts, decryptObject/verifyBlob etc.).

   pid(id) — trims a publicId to 8 chars for display. Lives in
   lib.js since it's pure, but used constantly below.
   NOTE: deliberately NOT named short() to avoid collision with
         the url-truncation var in lib.js's linkify().

   Load order: meshchat-lib.js → meshchat-gui.js → meshchat.js → statemachine.js
═══════════════════════════════════════════════════════════════ */
const CLIENT_VERSION = "0.9.0";

const POLL_INTERVAL_MS        	= 30_000;			// base interval between presence polls
const POLL_JITTER_MS          	= 10_000;			// ± random jitter added to poll interval
const PRUNE_INTERVAL_MS       	= 30_000;			// how often to sweep expired online entries
const BACKUP_INTERVAL_MS      	= 10 * 60 * 1000;	// periodic backup + restore-request sweep
const WS_RECONNECT_MS         	= 3_000;			// delay before reconnecting signal websocket
const RELAY_CONNECT_TIMEOUT_MS 	= 5_000;			// max wait for relay websocket to open
const RELAY_RECONNECT_MS      	= 5_000;			// delay before reconnecting a persistent relay
const RESTORE_COOLDOWN 			= 5 * 60 * 1000;
const BACKUP_THRESHOLD  		= 2;
const BACKUP_OFFER_TTL   		= 60_000;
const RELAY_IDLE_MS  			= 30_000;
const RETENTION_COUNT 			= 15;   			// per-contact local persistence cap — see selectRetainedMessages
const X4DH_PROPOSAL_TIMEOUT_MS 	= 60_000;			// how long EK_A_priv is held awaiting session:ack — see X4DH.md §7.1

/* ══════════════════════════════════════════
   DEVICE REGISTRY — retention tuning
   Was 90 days / 20 devices, checked only inside loadDeviceRegistry()
   (i.e. once, at login). In practice a contact's registry can grow well
   past the cap mid-session — every app:message receipt and every
   self-sync accept/push calls recordKnownDevice(), which writes
   unconditionally and never trims — so a chatty session (or a contact
   who churns through one-off/incognito devices that never reconnect)
   could badly overshoot 20 entries for hours before the next reload
   ever swept it back down.
   Lowered to 30 days (devices that vanish — incognito windows, etc. —
   were sitting in the list for a full quarter before aging out, well
   past the point they were ever useful) and now enforced periodically
   via pruneDeviceRegistry()/DEVICE_PRUNE_INTERVAL_MS below, not just at
   load. Deliberately independent of FANOUT_STALE_MS (7 days, further
   down) — that one governs whether a device still gets its own X4DH-
   targeted send; this one governs whether it's kept in the registry at
   all. A device can fall out of fanout-freshness (7d) well before it's
   actually pruned from the list (30d) — that's intentional, not a bug
   to reconcile: fanout staleness is about not wasting a targeted
   encrypt+send on a probably-dead device, while registry retention is
   about not letting the popover/storage grow unbounded. The two don't
   need to share a number.
══════════════════════════════════════════ */
const DEVICE_REGISTRY_CUTOFF_MS  = 30 * 24 * 60 * 60 * 1000;   // was 90 days
const MAX_DEVICES_PER_IDENTITY   = 20;
const DEVICE_PRUNE_INTERVAL_MS   = 10 * 60 * 1000;   // periodic sweep, piggybacked on its own timer rather than only running at login

/* ══════════════════════════════════════════
   STATE
══════════════════════════════════════════ */
const state = {
  user: null, publicId: null, shareableKey: null,
  keys: null, cryptoKey: null, encKey: null,
  // storeKey / loc / settings — the local storage layer, see LOCAL STORAGE below.
  // storeKey encrypts what sits in this browser (cryptoKey = backupKey stays for
  // what leaves the device); loc = the four opaque localStorage entry names;
  // settings = the small scalars of the settings blob (knownDevices and
  // sendCounters live in their own state fields, the blob just carries them).
  storeKey: null, loc: null, settings: { deviceSeed: null, push: false, theme: null },
  contacts: {}, peerBackups: {}, peerTokens: {}, knownDevices: {}, sendCounters: {},
  currentChat: null, ws: null, online: new Set(),
  unread: {}, knownDeviceFingerprints: {},
  // vapidPublicKey — this relay's VAPID public key, from the most recent
  // sig:relay_info. pushSyncedRelayWss — the wss URL we've already sent
  // sig:push_subscribe to THIS session; lets ensurePushSubscription()
  // skip resending on every ordinary reconnect to the same relay, while
  // still firing again automatically after a migration (new relay = new
  // key = mismatch against this).
  vapidPublicKey: null, pushSyncedRelayWss: null,
  // endpointId — separate HKDF derivation off the same device seed as
  // deviceId, deliberately unlinkable from it. See deriveDeviceEndpointId
  // (lib.js) and getOrCreateDeviceSeed below. Local-only until presented
  // to the relay at auth time (sig:auth_init) and, passively, to contacts
  // inside message payloads — never in serialiseContacts()/backups, same
  // tier as deviceId itself.
  endpointId: null,
  // x4dhSessions — X4DH.md session-establishment state, keyed by
  // contactId -> theirDeviceId -> { sessionEpoch, stage, rootKey, ... }.
  // Loaded/saved by loadX4DHSessions()/saveX4DHSessions() below, local-
  // only, never in serialiseContacts()/backups (see that section for why it
  // keeps its own storage entry rather than sharing the settings one).
  x4dhSessions: {}
};

const SIGNAL_URL		=`wss://${window.location.hostname}/ws/`;
// LEGACY localStorage names (<name>_<publicId>). Nothing writes these any more:
// they are read once by migrateLegacyStorage() and removed by it (and by
// selfDestruct, in case a migration never ran). Current layout: LOCAL STORAGE below.
const STORAGE_KEY		= "meshchat_contacts";
const PEER_BACKUP_KEY	= "meshchat_peer_backups_v1";
const PEER_TOKEN_KEY	= "meshchat_peer_tokens_v1";
const DEVICE_REGISTRY_KEY = "meshchat_known_devices_v1";
const DEVICE_KEY_STORAGE = "meshchat_device_seed_v1";
const SEND_COUNTER_KEY = "meshchat_send_counters_v1";
const PUSH_PREF_KEY = "meshchat_push_pref_v1";
const X4DH_SESSION_KEY = "meshchat_x4dh_sessions_v1";
const LEGACY_THEME_PREFIX = "meshchat-theme-";   // + publicId (meshchat-gui.js THEME_KEY + "-")
const EXCHANGE_COUNT	= 10;

/* ══════════════════════════════════════════
   RESTORE HANDSHAKE — rate limiting
   Three distinct jobs used to share ONE map (lastRestoreTime), which
   meant activity on any one of them could silently suppress a
   completely different device's legitimate turn for up to
   RESTORE_COOLDOWN:
     1. OUTBOUND — sendRestoreRequest deciding whether to send another
        restore_req to this identity. Stays identity-level: we address
        restore_req at the identity broadly, not at a specific device.
     2. INBOUND SERVE — handleRestoreRequest deciding whether to bother
        acking an incoming restore_req. Device-keyed: restore_req is
        mandatory-signed and already decrypted by the point this check
        runs, so plain.deviceId is fully trustworthy here.
     3. INBOUND ACCEPT — handleRestorePush deciding whether to bother
        processing an incoming restore_push. Endpoint-keyed once the
        packet's signature verifies — restore_push carries no deviceId
        at all (see protocol.md), only endpointId via the compound
        `from`, and only trustworthy post-verification. Falls back to
        identity-level for the unverifiable case, same tier the rest of
        this handshake family already uses.
   Kept as three separate maps rather than one with mixed key shapes —
   deviceId and endpointId are deliberately unlinkable namespaces (see
   deriveDeviceEndpointId in lib.js); a map mixing device-keyed and
   endpoint-keyed entries side by side invites exactly the kind of
   correlation-by-accident this app otherwise goes out of its way to
   avoid.
══════════════════════════════════════════ */

// 1. OUTBOUND — sendRestoreRequest's own send cadence toward an identity.
const lastRestoreRequestSent = {};

function canSendRestoreRequest(id) {
  const last = lastRestoreRequestSent[id];
  return !last || (Date.now() - last) > RESTORE_COOLDOWN;
}
// Called whenever a restore_push actually lands and gets processed for
// this identity — regardless of which of their devices sent it — since
// that's what completes the outbound request/response cycle from our
// side. Also clears pendingRestoreRequest, letting a future genuine gap
// trigger a fresh request instead of staying wedged on the old one.
function markRestoreRequestFulfilled(id) {
  lastRestoreRequestSent[id] = Date.now();
  pendingRestoreRequest.delete(id);
}

// 2. INBOUND SERVE — handleRestoreRequest's "did I just ack this device
// recently" gate. Falls back to the bare identity if deviceId is somehow
// unavailable (shouldn't happen on this path — see call site).
function inboundServeKey(id, deviceId) { return deviceId ? `${id}:${deviceId}` : id; }
const lastRestoreRequestServed = {};
function canServeRestoreRequest(id, deviceId) {
  const last = lastRestoreRequestServed[inboundServeKey(id, deviceId)];
  return !last || (Date.now() - last) > RESTORE_COOLDOWN;
}
function markRestoreRequestServed(id, deviceId) {
  lastRestoreRequestServed[inboundServeKey(id, deviceId)] = Date.now();
}

// 3. INBOUND ACCEPT — handleRestorePush's "did I just accept a push from
// this specific device recently" gate. endpointId is only ever passed in
// once verified by the caller — an unverified/absent one collapses to
// the bare identity, same soft-verification tier the rest of this
// handshake pair already uses.
function inboundAcceptKey(id, endpointId) { return endpointId ? `${id}:${endpointId}` : id; }
const lastRestorePushAccepted = {};
function canAcceptRestorePush(id, endpointId) {
  const last = lastRestorePushAccepted[inboundAcceptKey(id, endpointId)];
  return !last || (Date.now() - last) > RESTORE_COOLDOWN;
}
function markRestorePushAccepted(id, endpointId) {
  lastRestorePushAccepted[inboundAcceptKey(id, endpointId)] = Date.now();
}

/* ══════════════════════════════════════════
   INBOUND DUPLICATE SUPPRESSION — short window
   Mirrors the restore-cooldown trackers' shape just above, but generic across
   packet kinds — keyed by a caller-supplied "kind:senderId" string rather
   than baked to one packet type. Exists for the case a sender's own
   traffic (a near-simultaneous retry, or more than one live device
   answering the same broadcast) delivers the functionally same packet
   twice within the same second or two — mergeMessages() etc. already
   make RE-PROCESSING harmless, this is purely about not doing the
   redundant work (a doubled log line, a redundant re-send, a repeat
   merge) in the first place. A few seconds is enough to catch "two
   sessions answered in the same tick," nowhere near enough to ever
   suppress a genuinely later occurrence of the same packet type from the
   same sender (e.g. the next ~10-minute backup cycle).
══════════════════════════════════════════ */
const DEDUP_WINDOW_MS = 3000;
const _recentInbound  = new Map();   // "kind:senderId" → last-seen timestamp

function isDuplicateInbound(key, windowMs = DEDUP_WINDOW_MS) {
  const now  = Date.now();
  const last = _recentInbound.get(key);
  _recentInbound.set(key, now);
  return last !== undefined && (now - last) < windowMs;
}

// ekDedupTag(ek) — short fingerprint of a packet's ephemeral public key,
// for dedup keys on the wrapped push types (restore_push/backup_push).
// isDuplicateInbound stamps its timestamp on EVERY call, including for a
// packet that then fails to unwrap — so keying a push's dedup on
// (sender, endpoint) alone lets a push that was never addressed to us
// (one broadcast reply meant for a sibling device's ephemeral) poison the
// window for the genuinely-ours push arriving milliseconds later from the
// same endpoint, which then got suppressed as a "duplicate" (debug-only
// line, invisible). Two distinct pushes always carry distinct ek values;
// a true redelivery of the same push carries the same one — so adding
// this to the key keeps real duplicate suppression while letting
// different replies from one endpoint through independently.
function ekDedupTag(ek) {
  const b = tryBytes(ek);   // int array (<= 0.6.3) or base64url string
  if (!b || !b.length) return "";
  return ":" + bytesToHex(b.subarray(0, 6));
}

/* ══════════════════════════════════════════
   ONLINE PRESENCE — time-based expiry
══════════════════════════════════════════ */
const onlineTimestamps = {};
const ONLINE_EXPIRY    = 300_000;

function markOnline(id) {
  const wasOnline = state.online.has(id);
  onlineTimestamps[id] = Date.now();
  state.online.add(id);
  touchDot(id);   // gui.js — fading-dot timestamp
  if (!wasOnline) mlog.info(`● ONLINE       ${pid(id)}`);
  // X4DH.md §13.2 — presence is the observation point Roadmap.md flags
  // for this: id is DEMONSTRABLY online right now (that's what got us
  // called), so any of its sessions still sitting at RK0 well past the
  // original handshake's own window is worth a human noticing. See
  // checkStuckX4DHSessions's own comment for what this does with that
  // signal — logging fires on every call regardless, but automatic
  // retry only ever fires on a genuine false→true transition, never on
  // routine re-confirmation of an already-known-online peer.
  checkStuckX4DHSessions(id, !wasOnline);
  // 6.0.0 — a contact coming online while we hold no session with one of its
  // fresh devices is the cheapest moment to nudge the bootstrap (see HELLO).
  if (!wasOnline) maybeHelloOnTransition(id);
}

function pruneOnline() {
  const now = Date.now();
  let pruned = false;
  for (const id of state.online) {
    if (!onlineTimestamps[id] || (now - onlineTimestamps[id]) > ONLINE_EXPIRY) {
      state.online.delete(id);
      clearDot(id);
      pruned = true;
      mlog.info(`○ GONE(prune)  ${pid(id)}`);
    }
  }
  if (pruned) renderContactList();
}
setInterval(pruneOnline, PRUNE_INTERVAL_MS);

// Device identity — local-only, never synced, never included in any
// backup/export. The raw seed is the durable secret; deviceId is just its
// derived public form, same shape as publicId (SHA-256[0:12]
// base64url via derivePublicId — reused directly, not reimplemented).
// Deliberately generated through the SAME curve family already in use
// for signing (ed25519.getPublicKey) rather than pulling in a new
// dependency. A future X25519 (DH) key for real per-device forward
// secrecy can be derived from this same seed later via the standard
// birational Ed25519↔X25519 conversion — no re-keying, no redistribution,
// no "deviceId v1 vs v2" when that work actually happens.
// The seed lives in the settings blob (loadSettings must have run). A NEW seed
// is written through before it is handed out — the one settings write that is
// not debounced: the deviceId derived from it is about to be announced, and a
// seed that never landed would announce one that a reload then cannot reproduce.
async function getOrCreateDeviceSeed() {
  const existing = state.settings.deviceSeed;
  if (existing) return base64ToRaw(existing);
  const seed = crypto.getRandomValues(new Uint8Array(32));
  state.settings.deviceSeed = rawToBase64(seed);
  scheduleSettingsSave();
  if (!(await flushSettings())) { state.settings.deviceSeed = null; throw new Error("could not store the device identity — is browser storage full or blocked?"); }
  mlog.info("DEVICE     new device identity generated");
  return seed;
}

// deviceId and endpointId (lib.js) are two SEPARATE derivations off the
// SAME seed — see deriveDeviceEndpointId's comment for why that separation
// matters. Split out from the old getOrCreateDeviceId so login can derive
// both from one seed fetch/generate rather than duplicating the
// get-or-create logic per derivation.
async function getOrCreateDeviceId(seed) {
  const publicKey = ed25519.getPublicKey(seed);
  return await derivePublicId(publicKey);
}

async function computeBackupFingerprint() {
  const enc  = new TextEncoder();
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(JSON.stringify(serialiseContacts())));
  return btoa(String.fromCharCode(...new Uint8Array(hash).slice(0, 12))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}
// key MUST be the caller's ECDH-derived key for the specific sender
// (contact.encKey) — never state.encKey used blindly. Under the old
// symmetric-by-address scheme every sender encrypted with the recipient's
// own raw AES key, so decrypting with state.encKey always happened to
// work regardless of who sent it. That's no longer true: each pairwise
// ECDH secret is DIFFERENT per contact, so the caller must resolve which
// contact.encKey applies (self-targeted packets still work uniformly here,
// since state.contacts[state.publicId].encKey IS state.encKey — self-ECDH).
// This helper stays generic — it takes whatever key the caller resolves,
// legacy identity-level OR (as of this pass) an X4DH per-device wire key.
// See decryptIncomingMessage below for how app:message's receive path
// now resolves WHICH key to hand this.
async function decryptMessage(blob, key, aad) {
  // v missing = v0 (legacy unversioned), v:1 = AES-256-GCM explicit,
  // v:2 = v1 + envelope-bound (AAD) — see ENV_LABEL/envelopeAad in lib.js.
  // Passing an aad REQUIRES v:2 (no fallback to an unbound blob); without
  // one, a v:2 blob is refused (it couldn't decrypt without its binding anyway).
  if (blob.v !== undefined && blob.v > 2) throw new Error(`unsupported message version v${blob.v}`);
  if (aad) { if (blob.v !== 2) throw new Error(`message blob v${blob.v} lacks envelope binding`); }
  else if (blob.v === 2)       throw new Error("message blob v2 needs its envelope binding to decrypt");
  const params = { name: "AES-GCM", iv: toBytes(blob.iv, 12) };
  if (aad) params.additionalData = aad;
  const plain = await crypto.subtle.decrypt(params, key, toBytes(blob.data));
  return JSON.parse(new TextDecoder().decode(plain));
}
function signBlob(blob){
  const bytes=new TextEncoder().encode(JSON.stringify(blob));
  const sig=ed25519.sign(bytes,state.keys.signingKeySeed);
  return b64e(sig);   // base64url string on the wire since 0.6.4 (verifyBlob still reads either form)
}

/* ══════════════════════════════════════════
   PER-MESSAGE SIGNATURES (0.6.2)
   Every message we compose carries its own ed25519 signature, made with the
   identity key (so any of our devices can sign, and any holder can verify
   against the sender's public key). It exists for one reason: a SYNC batch
   (app:sync) is signed by the peer as a whole, which proves the BATCH came
   from them — not that every message in it is something we said. Without a
   per-message signature a peer could slip entries with from=<us> into our own
   conversation history. With it, an entry claiming to be ours is accepted as
   verified only if WE signed it; the peer can only relay what we signed.
   The signature lives inside the encrypted payload and on the stored record
   (`sig`, base64url), so the receiver keeps the SENDER's signature next to the
   copy it holds — which is what lets a wiped device restore its own sent
   messages, verified, from the peer.
   Signed: label, id, from, to, ts, type and the type's content (text; kind +
   text; mimeType; targetId + emoji). `to` is the other party of the
   conversation, so a message signed for one contact cannot be replayed into
   another conversation — it is NOT stored; the verifier supplies it from the
   conversation it is checking. NOT signed: deviceId / n / ack pointers
   (ordering hints, never authorship), status, valid, and media bytes (media is
   transient; the stub's mimeType is covered, the payload is not).
   A record whose stored ts was clamped on receipt (clampMsgTs) no longer
   matches what was signed, so it is stored without a signature.
   SYNC_ACCEPT_UNSIGNED_OWN is the transition switch: while true, an UNSIGNED
   entry with from=<us> in a peer's sync batch (a message from before this
   existed) is still accepted, stored valid:false and shown with the usual
   "⚠ unverified" tag. Set it false and such entries are dropped. An entry whose
   signature is present but WRONG is always dropped.
══════════════════════════════════════════ */
const MSG_SIG_LABEL = "meshchat/msg/1";
const SYNC_ACCEPT_UNSIGNED_OWN = true;

function ownSignPublicKey() { return state.contacts?.[state.publicId]?.signPublicKey || null; }

// The exact object that is signed / verified. null = this record is not signable.
function msgSigBody(m, toId) {
  if (!m || typeof m.id !== "string" || typeof m.from !== "string" || typeof toId !== "string" || !Number.isFinite(m.ts)) return null;
  const t = m.type || "text";
  const b = { l: MSG_SIG_LABEL, id: m.id, from: m.from, to: toId, ts: m.ts, type: t };
  if (t === "text") {
    if (typeof m.text !== "string") return null;
    b.text = m.text;
  } else if (t === "system") {
    if (typeof m.text !== "string") return null;
    b.kind = typeof m.kind === "string" ? m.kind : null; b.text = m.text;
  } else if (t === "audio" || t === "image") {
    b.mimeType = typeof m.mimeType === "string" ? m.mimeType : null;
  } else if (t === "reaction") {
    if (typeof m.targetId !== "string") return null;
    b.targetId = m.targetId; b.emoji = (typeof m.emoji === "string" && m.emoji) ? m.emoji : null;
  } else return null;
  return b;
}

// Sign a message WE are composing. `toId` = the contact it goes to (our own id
// for the self chat). Returns a base64url string, or undefined if it can't be
// signed — callers then simply send/store it unsigned, as before.
function signMessage(m, toId) {
  try {
    const body = msgSigBody(m, toId);
    return body ? signBlob(body) : undefined;
  } catch(e) { return undefined; }
}

function verifyMessageSig(m, sig, signerKey, toId) {
  try {
    if (typeof sig !== "string" || sig.length > 100 || !signerKey) return false;
    const body = msgSigBody(m, toId);
    if (!body) return false;
    const raw = base64ToRaw(sig);
    return raw.length === 64 && verifyBlob(body, raw, signerKey);
  } catch(e) { return false; }
}

// Who must have signed a message claiming `from`, in the conversation with
// `peerId`, and who it was addressed to. null = `from` is not a party to it.
function msgSigSigner(from, peerId) {
  if (from === state.publicId) return { key: ownSignPublicKey(), to: peerId };
  if (from === peerId)         return { key: state.contacts[peerId]?.signPublicKey || null, to: state.publicId };
  return null;
}

/* ══════════════════════════════════════════
   PACKET ENVELOPE — app:message, app:migrate (blob + AAD)
   These two carry { type, from, to, blob, sig } and used to sign only
   the blob. type/from/to are outside the ciphertext, so a relay could
   retype a packet (an ordinary legacy-key app:message re-labelled
   app:burn blocked a contact and wiped the conversation — reproduced
   against 0.5.6), reflect it back at its sender, or redirect it to another
   device. Now:
     - the signature covers { type, from, to, blob } (same convention the
       call/data/session/handshake packets already use — their `type` is
       inside the signed JSON, so a signature for one type can never verify
       as another);
     - the ciphertext is bound to [type, from, to] as AES-GCM AAD, so the
       same rewrite fails at decrypt and the packet is dropped.
   app:burn and app:sync used to be in this group; both are now SIGN-ONLY
   (no blob, no AAD, no pairwise key — their fields sit in plaintext inside
   the signature; see handleBurn / buildSyncPacket), so they no longer use
   the legacy static-static key at all.
   sealEnvelope() is the ONE place such a packet is built; receivers pass
   envelopeAad(msg.type, msg.from, msg.to) — built from the packet AS
   RECEIVED, never from anything inside the payload — to decryptMessage and
   check verifyEnvelope(msg, key). `to` is bare ("id") or compound
   ("id::endpointId"), exactly as sent.
══════════════════════════════════════════ */
function signEnvelope(type, from, to, blob) {
  return signBlob({ type, from, to, blob });
}
function verifyEnvelope(msg, contactSignPublicKey) {
  if (!msg.sig || !contactSignPublicKey) return false;
  return verifyBlob({ type: msg.type, from: msg.from, to: msg.to, blob: msg.blob }, msg.sig, contactSignPublicKey);
}
async function sealEnvelope(type, from, to, key, payload) {
  const blob = await encryptMessage(key, payload, envelopeAad(type, from, to));
  return { type, from, to, blob, sig: signEnvelope(type, from, to, blob) };
}
// The R1 form of the same thing (app:message content): the blob is a v:3 CHAIN message under
// a one-time key, its header { g, i, t } sits beside iv/data, and the AAD binds [type, from, to]
// AND the header's generation and position (lib: chainAad). The signature covers the whole
// blob, header included. mk is zeroed here — a message key is used exactly once.
async function sealChainEnvelope(type, from, to, mk, hdr, payload) {
  const blob = await encryptChainMessage(mk, payload, hdr, chainAad(type, from, to, hdr.g, hdr.i, hdr.dh, hdr.pn));
  mk.fill(0);
  return { type, from, to, blob, sig: signEnvelope(type, from, to, blob) };
}

// Is this packet addressed to THIS device? A bare "id" means any device of
// the identity; "id::endpointId" additionally names one device — and the
// endpoint part used to be ignored by every receive handler (the relay
// routes on it, but a relay is exactly who can't be trusted to). Replaces
// the old bare-id comparison on `msg.to` at every handler.
function isAddressedToMe(to) {
  const { id, endpoint } = parseAddress(to);
  return id === state.publicId && (!endpoint || endpoint === state.endpointId);
}

function getLast(contactId, n = EXCHANGE_COUNT) { return selectRetainedMessages(state.contacts[contactId]?.messages || [], n); }

function pollBatchSize() {
  return Math.min(10, Math.max(3, Math.round(Object.keys(state.contacts).length * 0.1)));
}

function pollContacts() {
  const others = Object.keys(state.contacts)
    .filter(id => id !== state.publicId)
    .sort(() => Math.random() - 0.5)
    .slice(0, pollBatchSize() - 1);
  sendSignal({ type: "sig:announce", ids: [state.publicId, ...others] });
  mlog.debug(`POLL       queried ${1 + others.length} id(s)`);
}

let pollTimer = null;

function schedulePoll() {
  clearTimeout(pollTimer);
  const jitter = (Math.random() - 0.5) * POLL_JITTER_MS;
  pollTimer = setTimeout(() => { pollContacts(); schedulePoll(); }, POLL_INTERVAL_MS + jitter);
}

/* ══════════════════════════════════════════
   DELIVERY STATUS RECONCILIATION
   Pulled out of receiveMessage's inline flip so every mergeMessages()
   call site can re-run it after a merge, not just the live-receive path.
   A reaction (any emoji, or the null-emoji auto-ack — see protocol.md's
   Delivery Acknowledgement section) targeting one of OUR OWN outbound
   messages proves a real device decrypted+verified it, REGARDLESS of
   whether that reaction arrived live, via peer backup push, via
   self-sync restore/backup push, or via manual app:sync exchange —
   those are all just different transports for the same fact. Without
   this being callable from every merge site, a reaction that only ever
   reaches us through, say, a restore push (e.g. it landed on a different
   one of our own devices first) would never flip the sender's status
   here, even though the underlying proof is just as real.
   Idempotent — only touches messages not already "delivered", safe to
   call after every merge regardless of whether anything actually changed.
══════════════════════════════════════════ */
function reconcileDeliveryStatus(contact) {
  if (!contact?.messages?.length) return;
  const ackedTargets = new Set(
    contact.messages.filter(m => m.type === "reaction" && m.targetId).map(m => m.targetId)
  );
  for (const m of contact.messages) {
    if (m.from === state.publicId && m.status && m.status !== "delivered" && ackedTargets.has(m.id)) {
      m.status = "delivered";
    }
  }
}

/* ══════════════════════════════════════════
   MISSING-MESSAGE RECONCILIATION
   recordKnownDevice() (above) only strikes an n off a device's `missing`
   list when a message carrying that EXACT n arrives live — it has no
   visibility into messages that show up any other way. That misses a
   real case: a message that was missing via the live path can still
   turn up through a peer backup push, a self-sync restore, or a manual
   app:sync exchange, all of which merge into contact.messages WITHOUT
   ever touching the device registry. Call this after every such merge
   (same call sites as reconcileDeliveryStatus) so `missing` reflects
   what's ACTUALLY on disk, not just what arrived through one specific
   channel.
   Matching is by (deviceId, n) where the stored message has a deviceId
   (see receiveMessage) — for older messages saved before that field
   existed, falls back to matching by n alone against contact.publicId,
   which is imprecise for a contact running multiple devices but never
   wrong in the sense of clearing a genuinely-still-missing message: the
   message we matched against is real and present either way.
══════════════════════════════════════════ */
function reconcileMissingDevices(contact) {
  if (!contact?.publicId) return;
  const devices = state.knownDevices[contact.publicId];
  if (!devices) return;
  let changed = false;
  for (const [deviceId, info] of Object.entries(devices)) {
    if (!Array.isArray(info.missing) || !info.missing.length) continue;
    const present = new Set(
      (contact.messages || [])
        .filter(m => m.n != null && (m.deviceId ? m.deviceId === deviceId : true))
        .map(m => m.n)
    );
    const before = info.missing.length;
    info.missing = info.missing.filter(n => !present.has(n));
    if (info.missing.length !== before) changed = true;
  }
  if (changed) saveDeviceRegistry();
}

/* ══════════════════════════════════════════
   STORAGE
   Audio messages are stripped of their data
   before serialising — only a stub is kept so
   the conversation timeline stays intact.
   Raw audio lives in audioCache (memory only).
══════════════════════════════════════════ */
// { local: true } is saveContacts' own write to this device's storage — the only
// caller that keeps status:"waiting" (see serialiseMessage). Every other caller
// (self-sync pushes, exports, the backup fingerprint) gets the default, which
// strips it: the safe direction to get wrong.
function serialiseContacts({ local = false } = {}) {
  const out = {};
  for (const [id,c] of Object.entries(state.contacts))
    out[id] = { name: c.name, publicId: c.publicId, shareableKey: c.shareableKey,
                messages: selectRetainedMessages(c.messages, RETENTION_COUNT).map(m => serialiseMessage(m, local)),
                blocked: c.blocked || false,
                lastStateChange: c.lastStateChange || 0,
                lastRelay:       c.lastRelay       || null,
                lastRelaySeen:   c.lastRelaySeen    || 0 };
  return out;
}

// One message as it leaves this device. status:"waiting" (6.0.0) means "THIS device
// still has to send this" — meaningless on any other device, where a restored
// copy would sit at "waiting" forever (and, were it ever flushed, be sent twice).
// So it survives only in this device's own storage write (local) and is stripped
// from everything else. The in-memory object is never touched.
function serialiseMessage(m, local) {
  const o = m.type === "audio" ? { ...m, data: null, expired: true } : m;
  return (!local && o.status === "waiting") ? { ...o, status: undefined } : o;
}

// Contacts-only variant for the CONTACT-path peer backup (sync:backup_push
// to someone other than ourselves) — deliberately a separate function, not
// a flag on serialiseContacts() above. Every other caller of
// serialiseContacts() (saveContacts' own local-storage write, self-sync's
// full push/mini-backup, exportBackup, computeBackupFingerprint) needs the
// real message history and must be completely unaffected by this — a
// shared function with a strip-messages flag would risk one of those call
// sites someday passing the wrong flag by accident. This one is only ever
// called from saveContactsBackup, for the blob handed to
// pushBackupToContacts' non-self branch.
//
// Why: a peer holding your backup is functionally a third party with an
// encrypted copy of your conversation history sitting on their device
// indefinitely (peerBackups is never expired or pruned) — useful for
// restoring your CONTACT LIST after a wipe, but message content never
// needed to ride along for that to work, and every message you've ever
// sent that contact was already visible to them anyway, encrypted with
// their own copy of the pairwise/X4DH key. Metadata a contact needs to
// restore your contact list — name, shareableKey, blocked, type,
// lastStateChange, lastRelay/lastRelaySeen — is unaffected; only messages
// is forced empty. mergeMessages(existing, []) is already a safe no-op on
// the receiving end, so no wire/receive-side change is needed elsewhere.
function serialiseContactsForPeers() {
  const out = {};
  for (const [id,c] of Object.entries(state.contacts))
    out[id] = { name: c.name, publicId: c.publicId, shareableKey: c.shareableKey,
                messages: [],
                blocked: c.blocked || false,
                lastStateChange: c.lastStateChange || 0,
                lastRelay:       c.lastRelay       || null,
                lastRelaySeen:   c.lastRelaySeen    || 0 };
  return out;
}

async function deserialiseContacts(raw){
  const out={};
  for(const[id,c]of Object.entries(raw)){
    const parts=c.shareableKey.split(".");
    const x25519PublicKey=base64ToRaw(parts[0]);
    const signPublicKey=parts.length>=2?base64ToRaw(parts[1]):null;
    // parts[2] is base64-encoded relay WSS — preserved as-is in shareableKey
    // encKey is no longer imported raw off the wire — it's derived fresh via
    // ECDH(ourX25519Seed, theirX25519PublicKey) every load. Works identically
    // for the self entry (id === state.publicId): X25519 against our own
    // public key is a well-defined DH operation, same result every device.
    // This remains the LEGACY/fallback key even after the X4DH wire-key
    // work below — nothing here changes.
    const encKey=await deriveSharedAesKey(state.x25519Seed,x25519PublicKey);
    out[id]={...c,encKey,x25519PublicKey,signPublicKey};
  }
  return out;
}

/* ══════════════════════════════════════════
   saveContacts() SERIALIZATION
   Without this, two overlapping calls (e.g. an outgoing send and an
   incoming auto-ack landing within the same tick of each other) race:
   each snapshots serialiseContacts() synchronously at call time, but the
   actual localStorage.setItem only lands after encryptObject's async
   crypto.subtle.encrypt + gzip finish. Nothing guarantees they finish in
   the order they started — whichever encryption happens to resolve
   SECOND wins the write, even if its snapshot was the OLDER, less
   complete one. Everything still looks correct live (the in-memory merge
   was always fine) — the loss is invisible until the next reload, which
   is exactly what made this hard to spot.
   Fix: a simple promise-chained mutex. Every call to saveContacts()
   queues behind whatever's currently in flight, so a snapshot is only
   ever taken (and only ever written) after the previous write has fully
   landed — out-of-order completion becomes structurally impossible
   rather than merely unlikely.
══════════════════════════════════════════ */
let _saveContactsChain = Promise.resolve();

/* ══════════════════════════════════════════
   PERSISTENCE HALT (0.6.2) — set once, by selfDestruct, never cleared
   Every save is asynchronous somewhere (encryptObject awaits crypto.subtle
   and gzip), so a save started before selfDestruct() removes the storage keys
   can finish AFTER it and write the identity straight back — contacts,
   session roots, all of it — onto a device that was just told it was wiped.
   The page reloads 300ms later, but a wipe that can be undone by a late
   write is not a wipe. So: selfDestruct raises this flag first, and every
   writer checks it at the last synchronous moment before localStorage.setItem
   (i.e. AFTER its own awaits, not just on entry — a check on entry alone is
   exactly the hole). Check-then-write is one synchronous stretch, so nothing
   can slip in between. Reload resets it, which is when it should reset.
══════════════════════════════════════════ */
let persistenceHalted = false;

/* ══════════════════════════════════════════
   UNREADABLE-BLOB QUARANTINE
   loadContacts / loadX4DHSessions fall back to an EMPTY state when the stored
   blob fails to decrypt or parse (corruption, a half-written value, a format
   we no longer understand). The very next save then replaces that blob with
   the empty state — a transient read problem became permanent data loss.
   Before falling back, the raw stored string is copied to "<key>_unreadable"
   (one slot per store, newest wins; same ciphertext, so it needs no extra
   protection, and selfDestruct removes it with the rest). Recovery is manual
   — nothing reads it back — but the data is no longer gone.
══════════════════════════════════════════ */
const UNREADABLE_SUFFIX = "_unreadable";
function quarantineUnreadable(storageKey, raw) {
  if (!raw || persistenceHalted) return;
  try { localStorage.setItem(storageKey + UNREADABLE_SUFFIX, raw); mlog.warn(`STORAGE    unreadable blob kept as ${storageKey}${UNREADABLE_SUFFIX}`); }
  catch(e) { mlog.err(`STORAGE    could not quarantine unreadable blob: ${e.message}`); }
}

/* ══════════════════════════════════════════
   LOCAL STORAGE — four encrypted entries, nothing readable
   Everything this browser keeps for an identity is one of four localStorage
   entries. Their NAMES are opaque (state.loc, derived from the master secret —
   deriveStorageLocators in lib.js, not the public publicId), their contents are
   AES-GCM under state.storeKey (derived, separate from backupKey, which is the
   one that leaves the device) and bound to their purpose (storeAad), so one
   entry cannot be swapped for another.
     contacts   contacts + messages (serialiseContacts({local:true}))
     sessions   X4DH session state — its own entry on purpose: the persistence
                contract below (saveX4DHSessions returns whether it landed)
     settings   device seed · knownDevices · sendCounters · push pref · theme
     held       peerBackups + peerTokens — what we keep FOR others, up to 1 MiB
                each; changes rarely, so it must not drag the small hot data
                into a megabyte rewrite
   Format versioning lives inside the payload ({v:1,…}), not in the key names.
   contacts / sessions have their own serialised writers (below); settings and
   held share a coalescing one: callers just mark them dirty (saveDeviceRegistry,
   saveSendCounters, setSetting, savePeerBackups…) and at most one write per
   STORE_DEBOUNCE_MS happens, always carrying the newest state. The only plaintext
   left in localStorage is meshchat-theme (last theme shown — the login screen
   needs it before anyone is logged in).
══════════════════════════════════════════ */
const STORE_DEBOUNCE_MS = 1000;
function storeAad(name) { return new TextEncoder().encode(JSON.stringify(["meshchat-store-v1", name])); }

function makeCoalescingWriter(name, snapshot) {
  let dirty = false, timer = null, chain = Promise.resolve();
  // Resolves true when everything marked dirty so far is on disk, false if the write failed or was refused.
  function flush() {
    if (timer) { clearTimeout(timer); timer = null; }
    const run = chain.then(async () => {
      if (!dirty) return true;
      if (!state.storeKey || !state.loc || persistenceHalted) return false;
      dirty = false;   // anything marked from here on is newer than the snapshot taken below
      try {
        const encrypted = await encryptObject(state.storeKey, snapshot(), storeAad(name));
        if (persistenceHalted) return false;   // wiped while we were encrypting — see PERSISTENCE HALT
        localStorage.setItem(state.loc[name], JSON.stringify(encrypted));
        return true;
      } catch(e) {
        dirty = true;   // still owed; the next change (or flush) tries again
        mlog.err(`STORAGE    ${name} save failed: ${e.message}`);
        return false;
      }
    });
    chain = run.catch(() => {});
    return run;
  }
  function schedule() {
    if (persistenceHalted) return;
    dirty = true;
    if (!timer) timer = setTimeout(flush, STORE_DEBOUNCE_MS);
  }
  return { schedule, flush };
}

const _settingsWriter = makeCoalescingWriter("settings", () => ({
  v: 1,
  deviceSeed:   state.settings.deviceSeed,
  push:         state.settings.push === true,
  theme:        state.settings.theme,
  knownDevices: state.knownDevices,
  sendCounters: state.sendCounters
}));
const _heldWriter = makeCoalescingWriter("held", () => ({
  v: 1, peerBackups: state.peerBackups, peerTokens: state.peerTokens
}));
function scheduleSettingsSave() { _settingsWriter.schedule(); }
function flushSettings()        { return _settingsWriter.flush(); }
function scheduleHeldSave()     { _heldWriter.schedule(); }
function flushHeld()            { return _heldWriter.flush(); }
// For logout: everything pending, on disk, before the page goes.
function flushStores()          { return Promise.all([flushSettings(), flushHeld()]); }

function setSetting(key, value) { state.settings[key] = value; scheduleSettingsSave(); }

const isPlainObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);

async function loadSettings() {
  state.settings = { deviceSeed: null, push: false, theme: null };
  state.knownDevices = {}; state.sendCounters = {};
  const raw = localStorage.getItem(state.loc.settings);
  if (!raw) return;
  try {
    const o = await decryptObject(state.storeKey, JSON.parse(raw), storeAad("settings"));
    if (!isPlainObject(o) || o.v !== 1) throw new Error("unsupported settings format");
    state.settings = {
      deviceSeed: typeof o.deviceSeed === "string" && o.deviceSeed ? o.deviceSeed : null,
      push:       o.push === true,
      theme:      typeof o.theme === "string" ? o.theme : null
    };
    state.knownDevices = isPlainObject(o.knownDevices) ? o.knownDevices : {};
    state.sendCounters = isPlainObject(o.sendCounters) ? o.sendCounters : {};
    mlog.debug(`STORAGE    settings loaded  devices=${Object.keys(state.knownDevices).length}  counters=${Object.keys(state.sendCounters).length}`);
  } catch(e) {
    // same stance as contacts: keep the raw blob aside before the next save replaces it
    quarantineUnreadable(state.loc.settings, raw);
    mlog.err("STORAGE    settings load failed: " + e.message);
  }
}

async function loadHeld() {
  state.peerBackups = {}; state.peerTokens = {};
  const raw = localStorage.getItem(state.loc.held);
  if (!raw) return;
  try {
    const o = await decryptObject(state.storeKey, JSON.parse(raw), storeAad("held"));
    if (!isPlainObject(o) || o.v !== 1) throw new Error("unsupported held-data format");
    state.peerBackups = isPlainObject(o.peerBackups) ? o.peerBackups : {};
    state.peerTokens  = isPlainObject(o.peerTokens)  ? o.peerTokens  : {};
    mlog.debug(`STORAGE    held for others loaded  backups=${Object.keys(state.peerBackups).length}  tokens=${Object.keys(state.peerTokens).length}`);
  } catch(e) {
    quarantineUnreadable(state.loc.held, raw);
    mlog.err("STORAGE    held-data load failed: " + e.message);
  }
}

/* ── ONE-TIME MIGRATION from the old layout (one readable key per thing, "<name>_<publicId>") ──
   Runs at login, after the identity lock and before anything loads. Per entry:
   read the old keys, write the new encrypted entry, read it back and compare,
   and only then remove the old keys. Anything that fails stays exactly where it
   was and is retried next login. An old contacts/sessions blob that cannot be
   decrypted is copied to "<new name>_unreadable" first (same stance as
   quarantineUnreadable). Safe to re-run: an entry that already exists is not
   overwritten, only checked before its old keys are dropped. */
async function migrateLegacyStorage() {
  const sfx = "_" + state.publicId;
  const get = (k) => { try { return localStorage.getItem(k); } catch(e) { return null; } };
  const parse = (k) => { try { const r = get(k); const v = r ? JSON.parse(r) : null; return isPlainObject(v) ? v : {}; } catch(e) { return {}; } };
  const oldKeys = {
    contacts: [STORAGE_KEY + sfx],
    sessions: [X4DH_SESSION_KEY + sfx],
    settings: [DEVICE_KEY_STORAGE + sfx, DEVICE_REGISTRY_KEY + sfx, SEND_COUNTER_KEY + sfx, PUSH_PREF_KEY + sfx, LEGACY_THEME_PREFIX + state.publicId],
    held:     [PEER_BACKUP_KEY + sfx, PEER_TOKEN_KEY + sfx]
  };
  const pending = STORE_NAMES.filter(name => oldKeys[name].some(k => get(k) !== null));
  if (!pending.length) return;
  mlog.info(`STORAGE    migrating old storage layout: ${pending.join(", ")}`);
  for (const name of pending) {
    try {
      const newKey = state.loc[name];
      if (get(newKey) === null) {
        let value;
        if (name === "contacts" || name === "sessions") {
          const raw = get(oldKeys[name][0]);   // the old blobs were encrypted under backupKey (state.cryptoKey)
          try { value = await decryptObject(state.cryptoKey, JSON.parse(raw)); }
          catch(e) {
            localStorage.setItem(newKey + UNREADABLE_SUFFIX, raw);
            mlog.warn(`STORAGE    old ${name} blob unreadable (${e.message}) — kept as ${newKey}${UNREADABLE_SUFFIX}`);
          }
        } else if (name === "settings") {
          value = { v: 1,
            deviceSeed:   get(DEVICE_KEY_STORAGE + sfx) || null,
            push:         get(PUSH_PREF_KEY + sfx) === "1",
            theme:        get(LEGACY_THEME_PREFIX + state.publicId) || null,
            knownDevices: parse(DEVICE_REGISTRY_KEY + sfx),
            sendCounters: parse(SEND_COUNTER_KEY + sfx) };
        } else {
          value = { v: 1, peerBackups: parse(PEER_BACKUP_KEY + sfx), peerTokens: parse(PEER_TOKEN_KEY + sfx) };
        }
        if (value !== undefined) {
          const encrypted = await encryptObject(state.storeKey, value, storeAad(name));
          localStorage.setItem(newKey, JSON.stringify(encrypted));
          const back = await decryptObject(state.storeKey, JSON.parse(localStorage.getItem(newKey)), storeAad(name));
          if (JSON.stringify(back) !== JSON.stringify(value)) {
            localStorage.removeItem(newKey);
            throw new Error("read-back did not match");
          }
        }
      } else {
        // a previous run got this far but not to the clean-up: the new entry must be readable before the old keys go
        await decryptObject(state.storeKey, JSON.parse(get(newKey)), storeAad(name));
      }
      oldKeys[name].forEach(k => localStorage.removeItem(k));
    } catch(e) {
      mlog.err(`STORAGE    migration of "${name}" failed: ${e.message} — old entries kept, will retry at next login`);
    }
  }
}

function saveContacts() {
  const run = _saveContactsChain.then(async () => {
    if (!state.storeKey || persistenceHalted) return;
    try {
      const encrypted = await encryptObject(state.storeKey, serialiseContacts({ local: true }), storeAad("contacts"));
      if (persistenceHalted) return undefined;   // wiped while we were encrypting — see PERSISTENCE HALT
      localStorage.setItem(state.loc.contacts, JSON.stringify(encrypted));
      return encrypted;
    } catch(e) {
      // previously an unhandled rejection here failed completely silently —
      // same failure shape as the race this function now prevents, just a
      // different trigger (crypto/storage error instead of ordering).
      mlog.err(`STORAGE    saveContacts failed: ${e.message}`);
      return undefined;
    }
  });
  // Chain continues regardless of this call's outcome — one failed save
  // must not permanently wedge every future save behind a rejected
  // promise. Caller still awaits `run` itself, so it observes success/
  // failure normally; only the QUEUE'S continuation is failure-proofed.
  _saveContactsChain = run.catch(() => {});
  return run;
}

let messagesSinceBackup = 0;

async function saveContactsBackup(force = false) {
  if (!state.cryptoKey) return;
  const encrypted = await saveContacts();   // full data — local storage only, unaffected by the peer-facing change below
  messagesSinceBackup++;
  if (!force && messagesSinceBackup < BACKUP_THRESHOLD) return;
  messagesSinceBackup = 0;
  // Contacts-only blob for the wire — see serialiseContactsForPeers' own
  // comment. Self-sync (pushBackupToContacts' id === state.publicId branch)
  // ignores this parameter entirely and builds its own full blob from
  // serialiseContacts() directly, so this only ever reaches other contacts.
  const peerBlob = await encryptObject(state.cryptoKey, serialiseContactsForPeers());
  pushBackupToContacts(peerBlob);
}

setInterval(() => {
  saveContactsBackup(true);
  for (const id of Object.keys(state.contacts)) {
    if (id !== state.publicId) sendRestoreRequest(id);
  }
}, BACKUP_INTERVAL_MS);

async function loadContacts() {
  try {
    if (!state.storeKey) { state.contacts = {}; return; }
    const raw = localStorage.getItem(state.loc.contacts);
    if (!raw) {
      state.contacts = {};
      mlog.info("STORAGE    no local data — fresh start");
      return;
    }
    try {
      state.contacts = await deserialiseContacts(await decryptObject(state.storeKey, JSON.parse(raw), storeAad("contacts")));
    } catch(e) { quarantineUnreadable(state.loc.contacts, raw); throw e; }
    const contactIds = Object.keys(state.contacts).filter(id => id !== state.publicId);
    mlog.info(`STORAGE    loaded ${Object.keys(state.contacts).length} contact(s)`);
    if (contactIds.length > 0) sessionFresh = false;
  } catch(e) {
    console.warn("storage load failed", e);
    mlog.err("STORAGE    load failed: " + e.message);
    state.contacts = {};
  }
}

// Both live in the "held" entry (see LOCAL STORAGE): loadHeld() reads them,
// these two just mark it dirty.
function savePeerBackups() { scheduleHeldSave(); }
function savePeerTokens()  { scheduleHeldSave(); }

/* ══════════════════════════════════════════
   DEVICE REGISTRY — load / prune / save
   pruneDeviceRegistry() is the reusable trim step (cutoff + per-identity
   cap, see DEVICE_REGISTRY_CUTOFF_MS/MAX_DEVICES_PER_IDENTITY above).
   Split out of loadDeviceRegistry() so it can ALSO run periodically (see
   the setInterval below) — previously this only ever ran once, at
   login, which let a churny session badly overshoot the cap for hours
   before the next reload swept it back down.
   loadDeviceRegistry() still separately handles one-time SHAPE migration
   (bare-timestamp entries → { lastSeen, lastN }, missing[] backfill) —
   that's a load-time upgrade of old data, not a repeated retention
   policy, so it deliberately stays out of the periodic sweep.
══════════════════════════════════════════ */
function pruneDeviceRegistry() {
  const cutoff = Date.now() - DEVICE_REGISTRY_CUTOFF_MS;
  let changed = false;
  for (const identityId of Object.keys(state.knownDevices)) {
    const devs = state.knownDevices[identityId];
    let entries = Object.entries(devs).filter(([, v]) => v.lastSeen > cutoff);
    if (entries.length !== Object.keys(devs).length) changed = true;
    if (entries.length > MAX_DEVICES_PER_IDENTITY) {
      entries = entries.sort(([, a], [, b]) => b.lastSeen - a.lastSeen).slice(0, MAX_DEVICES_PER_IDENTITY);
      changed = true;
    }
    state.knownDevices[identityId] = Object.fromEntries(entries);
  }
  if (changed) saveDeviceRegistry();
  return changed;
}
// Periodic sweep — same "don't wait for a reload" reasoning as
// pruneOnline's own setInterval just above. 10 minutes is deliberately
// coarse: this is bookkeeping hygiene, not a correctness-critical path,
// and piggybacking on a tighter interval (e.g. PRUNE_INTERVAL_MS's 30s)
// would just mean re-scanning every identity's device map far more often
// than the underlying data could plausibly have changed.
setInterval(pruneDeviceRegistry, DEVICE_PRUNE_INTERVAL_MS);

// state.knownDevices itself is read by loadSettings(); this is the load-time
// normalisation on top of it.
function loadDeviceRegistry() {
  try {
    if (!isPlainObject(state.knownDevices)) state.knownDevices = {};
    // one-time SHAPE migration only — retention (cutoff/cap) is now
    // pruneDeviceRegistry()'s job, called below and periodically thereafter.
    for (const identityId of Object.keys(state.knownDevices)) {
      const devs = state.knownDevices[identityId];
      // migrate pre-n entries: a bare lastSeen timestamp becomes
      // { lastSeen, lastN: 0 } — old data never had a counter to recover,
      // so it starts at 0 and gets corrected the next time this device
      // is actually seen sending something with an n on it.
      for (const devId of Object.keys(devs)) {
        if (typeof devs[devId] === "number") devs[devId] = { lastSeen: devs[devId], lastN: 0 };
        // migrate pre-`missing` entries too — an older registry entry
        // simply has no gap tracking yet; start empty rather than guess.
        if (devs[devId] && !Array.isArray(devs[devId].missing)) devs[devId].missing = [];
        // Older clients recorded 1..(first n seen − 1) as "missing" the first time a device
        // was heard from mid-stream. Those were never real gaps — drop the run that starts
        // at #1 (only a run anchored at 1 can be that artefact; later gaps stay).
        const mm = devs[devId]?.missing;
        if (mm && mm.includes(1)) {
          const set = new Set(mm);
          let k = 1;
          while (set.has(k)) set.delete(k++);
          devs[devId].missing = mm.filter(g => set.has(g));
        }
      }
    }
    pruneDeviceRegistry();
    saveDeviceRegistry();
    mlog.debug(`STORAGE    device registry loaded: ${Object.keys(state.knownDevices).length} identity(ies)`);
  } catch(e) { state.knownDevices = {}; }
}

function saveDeviceRegistry() { scheduleSettingsSave(); }

// shared by app:message receipt and the existing self-sync fingerprint
// tagging — local-only knowledge, never part of serialiseContacts()/backup.
// `n`, when provided, is the sender's per-(their device, us) send counter —
// see nextSendCounter() below for the mirror-image local-send side.
//
// Beyond bookkeeping, a gap BETWEEN two n's we actually saw is recorded into
// `missing` — the n's this device sent that we know we skipped — and shown on
// that device's row in the conversation details panel (ciDeviceBlock in
// meshchat-gui.js). There is deliberately NO banner in the message list: a
// per-device counter means little with several devices, and it read as an alarm.
// This is purely a DISPLAY hint, not a resend queue: there is no wire-level
// backfill request yet (see Roadmap.md). `missing` is capped at 50 entries
// since it exists to inform a person, not to be exhaustive.
//
// The FIRST n we ever see from a device is the baseline, not a gap: everything
// before it is history we never had (we joined late, the entry was created by a
// hello with no n, the relay evicted it), not messages "not received yet".
// Seeing [3,4,5,6,8] therefore misses only 7 — never 1 and 2. prevLastN === 0
// means "no numeric n seen yet" (a device's first send counter is 1, and entries
// created without an n also sit at 0), so it is the baseline test.
// An out-of-order arrival (n <= prevLastN) clears that n from `missing`
// if it was recorded, since the "missing" message just showed up late.
function recordKnownDevice(identityId, deviceId, n, endpointId) {
  if (!identityId || !deviceId) return;
  if (!state.knownDevices[identityId]) state.knownDevices[identityId] = {};
  const existing = state.knownDevices[identityId][deviceId];
  const prevLastN = (existing && typeof existing === "object") ? (existing.lastN || 0) : 0;
  let missing = (existing && Array.isArray(existing.missing)) ? existing.missing.slice() : [];
  let lastN = prevLastN;
  if (typeof n === "number") {
    if (prevLastN > 0 && n > prevLastN + 1) {   // prevLastN === 0: first n ever seen → baseline, nothing before it is "missing"
      for (let g = prevLastN + 1; g < n; g++) if (!missing.includes(g)) missing.push(g);
      mlog.debug(`DEVICE     n gap  id=${pid(identityId)}  device=${pid(deviceId)}  expected=${prevLastN + 1}  got=${n}  missing=${missing.length}`);
    } else if (n <= prevLastN && missing.includes(n)) {
      missing = missing.filter(g => g !== n);
      mlog.debug(`DEVICE     n late-arrival, cleared from missing  id=${pid(identityId)}  device=${pid(deviceId)}  n=${n}`);
    }
    lastN = Math.max(prevLastN, n);
  }
  // endpointId is learned passively, the same way deviceId itself is — only
  // adopt an explicitly-provided value, so an omitted field never silently
  // blanks out what's already known. Older/other callers that don't pass it
  // (e.g. restore paths) leave whatever's already on file untouched.
  const prevRoutingId = (existing && typeof existing === "object") ? existing.endpointId : undefined;
  state.knownDevices[identityId][deviceId] = {
    lastSeen: Date.now(), lastN, missing: missing.slice(0, 50),
    endpointId: endpointId || prevRoutingId || null
  };
  saveDeviceRegistry();
  // X4DH.md §13.3 — every call here is a chance the endpointId
  // precondition just got satisfied for a device we haven't
  // bootstrapped a session with yet. No-op the overwhelming majority
  // of the time (session already exists, we're not the fixed
  // initiator, or no endpoint yet) — see maybeTriggerX4DHPropose's own
  // comment for the full guard chain.
  maybeTriggerX4DHPropose(identityId, deviceId);
  // …and the mirror image for the RESPONDER side: a propose we couldn't ack
  // because this device's endpoint wasn't known yet (the first-contact race)
  // can be completed the moment this call learned it. No-op unless a
  // pendingAck is parked on the session.
  maybeCompleteDeferredAck(identityId, deviceId).catch(e => mlog.warn(`X4DH       deferred ack failed: ${e.message}`));
}

// state.sendCounters is read by loadSettings(); saving is just marking it dirty.
// (A counter lost to a crash inside the debounce window is bookkeeping only —
// nothing consumes `n` as a chain position yet, see nextSendCounter.)
function saveSendCounters() { scheduleSettingsSave(); }

// Local-only, per (THIS device, contact) outbound sequence — never
// included in serialiseContacts()/backups, same tier as the device seed
// itself. Deliberately not synced: two devices sharing one identity each
// keep their own independent counter, since there is no live, authoritative
// shared crypto state to arbitrate "whose turn" it is between them (see
// chat — this is the fork double-ratchet readiness has to respect here).
// Counts every outbound app:message payload (text/audio/image) to this
// contact regardless of relay-vs-signal delivery path — it tracks logical
// send order, not delivery success. Reactions are deliberately excluded.
// Bookkeeping only for now: nothing yet consumes `n` as a real chain
// position.
function nextSendCounter(contactId) {
  const n = (state.sendCounters[contactId] || 0) + 1;
  state.sendCounters[contactId] = n;
  saveSendCounters();
  return n;
}

// getAckPointer(contactId) — freshest usable (deviceId, n) pointer for
// contactId's conversation, or null if none exists yet.
//
// REWRITTEN (0.4.9) — the previous version read state.knownDevices and
// picked whichever of the CONTACT's devices had the largest lastSeen.
// That looked sound (it even excluded lastN:0 placeholders) but missed a
// sharper version of the same problem it was already trying to guard
// against: lastSeen is bumped by EVERY incoming packet from a device,
// including a bare RECEIVED-ack reaction (deviceId present, no n) — and
// since reactions are now fanned to every known device of a contact (see
// sendFannedX4DH below), a contact running two-plus devices means BOTH ack
// every message you send, independently, in whatever order their acks
// happen to race in. lastSeen stopped meaning "which device am I
// actually talking to" the moment that became true — it started meaning
// "whichever of this contact's devices most recently won an ack race,"
// pure noise with respect to conversational relevance. A real message
// several minutes old could out-rank one from seconds ago purely because
// its device's ack landed a few milliseconds later.
//
// It also never considered YOUR OWN last sent message at all — only the
// contact's devices were ever candidates — so a run of several outgoing
// messages with no reply in between would each independently point back
// at the same stale contact message instead of chaining onto each other.
//
// Fix: stop consulting the device registry for this. Look directly at
// contactId's own message list and take the single most recent (ts)
// entry that carries a real (deviceId, n) pair, EXCLUDING reactions
// (they never carry n, by design — see nextSendCounter) — regardless of
// whether it was sent by the contact or by us. ts is immutable content,
// set once at compose time; unlike lastSeen it can't be perturbed by
// unrelated later traffic. This requires outgoing messages to stamp
// their own deviceId on the LOCALLY stored copy too (previously only the
// wire payload got one, for the recipient's benefit) — see the four
// send functions below, each now doing so.
//
// Tiebreak on an exact ts collision: id string compare, same stable
// secondary key mergeMessages' own baseline sort already uses, so this
// and that sort agree on ordering for the (rare) exact-millisecond case.
function getAckPointer(contactId) {
  const messages = state.contacts[contactId]?.messages;
  if (!messages || !messages.length) return null;

  let best = null;
  for (const m of messages) {
    if (m.type === "reaction" || !m.deviceId || m.n == null) continue;
    if (!best || m.ts > best.ts || (m.ts === best.ts && m.id > best.id)) best = m;
  }
  return best ? { ackDeviceId: best.deviceId, ackN: best.n } : null;
}

/* ══════════════════════════════════════════
   CONTACT-FACING PER-DEVICE FANOUT
   resolveDeviceTargets(contactId) splits a contact's known devices into
   "targeted" (endpointId known AND seen within FANOUT_STALE_MS) and a
   single "needsBroadcast" flag: true whenever at least one known device
   is unresolved (no endpointId on file yet — an older client, or one
   that hasn't sent us anything this session) OR stale, OR there are no
   known devices at all (a fresh contact — today's only case, unchanged).
   Staleness never excludes a device — it only demotes it from "gets its
   own targeted send" to "gets the broadcast fallback like everyone
   else." Nothing is ever silently dropped by this function.

   This ADDRESSING split (targeted vs broadcast, who gets their own copy
   at all) is unchanged by the X4DH wire-key work below — what changed is
   ENCRYPTION: sendFannedX4DH (further down) now picks a per-device key
   for each TARGETED entry this function returns, rather than reusing one
   shared ciphertext across all of them the way the old sendFanned did.
══════════════════════════════════════════ */
const FANOUT_STALE_MS = 7 * 24 * 60 * 60 * 1000;   // 7 days. A device past this with NO session is demoted to the broadcast fallback; one with a session and a known endpointId stays targeted (see resolveDeviceTargets). Deliberately independent of DEVICE_REGISTRY_CUTOFF_MS's 30-day retention.

function resolveDeviceTargets(contactId) {
  const devices = state.knownDevices[contactId] || {};
  // Self-fanout (contactId === our own identity, e.g. sendSelfSync or a
  // self-chat message) must never target THIS device: it's in our own
  // registry (login calls recordKnownDevice(state.publicId, state.deviceId))
  // but with no endpointId, so left in it would read as "unresolved" forever
  // and force a legacy-key broadcast on every single self-send — and would
  // be a pointless echo to ourselves once an endpointId ever did get filed.
  // Identical to plain Object.entries() for every non-self contact.
  const entries = Object.entries(devices)
    .filter(([deviceId]) => !(contactId === state.publicId && deviceId === state.deviceId));
  const now = Date.now();

  const targeted = [];
  let needsBroadcast = entries.length === 0;   // fresh contact (or, for self, no sibling known yet)

  for (const [deviceId, info] of entries) {
    const isStale = (now - (info.lastSeen || 0)) > FANOUT_STALE_MS;
    // A device we hold an X4DH session with is worth addressing directly however long it
    // has been quiet: the targeted copy is encrypted under its own session key and
    // buffered in ITS endpoint bucket. Demoting it to the broadcast fallback instead sent
    // EVERY message to this contact a second time under the static legacy key, just
    // because one old device went quiet. Staleness still demotes a device with no session
    // (nothing to encrypt it under but the legacy key anyway), and stops mattering once
    // the registry prunes the device (DEVICE_REGISTRY_CUTOFF_MS).
    const hasSession = !!getX4DHSession(contactId, deviceId);
    if (info.endpointId && (!isStale || hasSession)) {
      targeted.push({ deviceId, endpointId: info.endpointId });
    } else {
      needsBroadcast = true;   // unresolved, or stale with no session — falls back, not dropped
    }
  }
  // knownCount — how many devices (excluding our own, in the self case) we
  // actually have on file. Lets a caller tell "nothing known at all"
  // (needsBroadcast true because entries is empty) apart from "known but
  // unresolved/stale" (needsBroadcast true because of a fallback) —
  // sendSelfSync needs exactly that distinction, ordinary fanout doesn't.
  return { targeted, needsBroadcast, knownCount: entries.length };
}

/* ══════════════════════════════════════════
   X4DH — SESSION ESTABLISHMENT (see X4DH.md)
   Root-key establishment, automatic bootstrap/retry, AND (as of this
   pass) the actual wire-message key used for real app:message traffic
   once a device pair has a session. See the design discussion this
   pass came out of for the full reasoning; summary of what's live now:
     - X4DH.md §3-§7: RK0/RK1 derivation, session:propose/session:ack
     - §13.1/§13.3: fixed initiator, passive endpoint-discovery trigger
     - §13.2 + Roadmap's automatic-retry pass: stuck-at-RK0 detection,
       a bounded (10-attempt) auto-retry gated on genuine online-
       transitions, re-arming on the next transition after exhaustion
     - THIS PASS: the session's root key (RK0 OR RK1 — either stage is
       eligible; see the design discussion for why RK0 was accepted
       despite its narrower forward-secrecy property, X4DH.md §10) is
       now used to derive a real AES-256-GCM key per (contact, device)
       pair, which sendFannedX4DH/decryptIncomingMessage use in place of
       the old identity-level static key for any device that has one.
       Was a static key per session. Since 0.8.0 (R1) the session root seeds
       two symmetric CHAIN ratchets (one per direction) and every message
       gets its own one-time key — see "session key material" below. Since
       0.9.0 (R2) generation 1 (RK1) is a full double ratchet: a DH step
       starts a new chain whenever the direction of conversation turns — see
       "generation 1 = double ratchet". Generation 0 (RK0) stays symmetric-only.
       The sparse ML-KEM step (R3) is later, separate work.
       As of 6.0.0 there is NO fallback: a device with no session yet
       receives nothing until one exists (hello -> bootstrap; sendContent
       holds the message meanwhile — see HELD OUTBOX). It used to degrade
       gracefully to the legacy identity-level key; it is a hard cutover now.
══════════════════════════════════════════ */

// X4DH.md §13.1 — fixed initiator per pair, eliminating proposal glare
// structurally rather than detecting/resolving it after the fact. Lower
// publicId always initiates, permanently, for both first bootstrap and
// any later reset. Self-sessions (contactId === state.publicId) can't
// use publicId to break the tie — both sides ARE the same identity — so
// this falls through to comparing deviceId instead, same permanence
// rule, decided once per device pair.
function isFixedInitiator(contactId, theirDeviceId) {
  if (contactId === state.publicId) return state.deviceId < theirDeviceId;
  return state.publicId < contactId;
}

// X4DH.md §7.1 — Alice cannot discard EK_A_priv the instant
// session:propose is sent; she needs it if/when session:ack arrives, to
// compute DH4. This map holds exactly that, in memory only — same
// sensitivity tier as the device seed itself, NEVER written to
// localStorage under any key. Keyed by contactId + the SPECIFIC target
// device's deviceId + sessionEpoch, since a contact can have several
// devices each mid-handshake with sessionEpochs of their own.
//
// X4DH_PROPOSAL_TIMEOUT_MS bounds how long a proposal stays "waiting for
// a live ack" before its ephemeral is discarded and the session simply
// stays at RK0 for that attempt (§7.1). This is NOT a "give up on ever
// talking to this device" timeout — it only governs the narrow window
// for the OPPORTUNISTIC live upgrade; a genuinely offline device still
// receives (and can adopt) the buffered propose whenever it reconnects,
// same as any other buffered packet — it just won't get the DH3/DH4
// upgrade unless a fresh propose is sent while both sides are actually
// online together. 60s mirrors BACKUP_OFFER_TTL's existing "how long is
// a live handshake still fresh" precedent in this file.
const pendingX4DHProposals = new Map();   // "contactId:theirDeviceId:sessionEpoch" -> { ekPriv, kemSk, kemPub, createdAt, timeoutHandle }

function pendingX4DHKey(contactId, theirDeviceId, sessionEpoch) {
  return `${contactId}:${theirDeviceId}:${sessionEpoch}`;
}

// Per-entry setTimeout, NOT a shared periodic sweep — confirmed live on
// meshdev that a single setInterval(..., X4DH_PROPOSAL_TIMEOUT_MS)
// started once at page load has no relationship to any individual
// entry's own creation time: a proposal created partway through the
// interval's current cycle survives past that cycle's tick (still under
// the threshold at that check) and isn't re-checked until the NEXT tick
// a full period later — observed letting an ack land ~94s after a
// proposal meant to expire at 60s complete normally. Tying the timer to
// the entry itself makes the deadline exact regardless of when in any
// shared schedule it happens to fall.
function schedulePendingX4DHExpiry(key) {
  return setTimeout(() => {
    const ent = pendingX4DHProposals.get(key);
    if (ent && ent.kemSk) ent.kemSk.fill(0);
    if (pendingX4DHProposals.delete(key)) {
      mlog.debug(`X4DH       proposal expired, ephemeral discarded  key=${key}`);
    }
  }, X4DH_PROPOSAL_TIMEOUT_MS);
}

/* ── session storage ──
   meshchat_x4dh_sessions_v1_<publicId> — local-only, identity-scoped,
   NEVER included in serialiseContacts()/backups/exports, same tier as
   the device seed and send counters. Unlike those, though, the VALUE
   stored here (a derived root key) is genuine session key material
   rather than bookkeeping — so unlike the plaintext device registry/
   send-counter storage, this is encrypted at rest with state.cryptoKey
   (the same key protecting contacts/messages), via the existing
   encryptObject/decryptObject helpers.

   Shape:
   {
     "<contactId>": {
       "<theirDeviceId>": {
         sessionEpoch, stage: "rk0"|"rk1", sendStage,
         rootKey (base64 — ONLY while stage is "rk0", see "session key material"),
         gens: { 0|1: { aux, s, r } }   (R1 chain state — same section),
         initiator, establishedAt, upgradedAt,
         retryAttempts, retryExhaustedAt, lastRetryAt
       }
     }
   }
── */
async function loadX4DHSessions() {
  try {
    if (!state.storeKey) { state.x4dhSessions = {}; return; }
    const raw = localStorage.getItem(state.loc.sessions);
    if (!raw) { state.x4dhSessions = {}; return; }
    try {
      state.x4dhSessions = await decryptObject(state.storeKey, JSON.parse(raw), storeAad("sessions"));
    } catch(e) { quarantineUnreadable(state.loc.sessions, raw); throw e; }
    // There is no classical RK1 any more. An rk1 record without the pq mark predates the
    // hybrid handshake: dropped, so the ordinary propose path rebuilds it as hybrid
    // (the fixed initiator proposes again on the next packet from that device; a responder's
    // next HELLO prompts the initiator). In memory only — the next save persists it.
    let droppedClassical = 0;
    for (const devs of Object.values(state.x4dhSessions)) {
      if (!isPlainObject(devs)) continue;
      for (const [did, s] of Object.entries(devs)) if (s && s.stage === "rk1" && s.pq !== true) { delete devs[did]; droppedClassical++; }
    }
    if (droppedClassical) mlog.warn(`STORAGE    ${droppedClassical} classical RK1 session(s) dropped — they are re-established as post-quantum hybrid`);
    const mig = await migrateSessionsToChains();   // R1: raw roots -> chain generations, once
    if (mig.converted || mig.dropped) {
      mlog.warn(`STORAGE    R1: ${mig.converted} session(s) converted to chain ratchets (raw roots deleted)${mig.dropped ? `, ${mig.dropped} unusable one(s) dropped` : ""}`);
      await saveX4DHSessions();
    }
    if (mig.r2Cutover) mlog.warn(`STORAGE    R2: ${mig.r2Cutover} RK1 session(s) from before the DH ratchet dropped (hard cutover) — they are re-established by the ordinary propose/HELLO path`);
    mlog.debug(`STORAGE    X4DH sessions loaded: ${Object.keys(state.x4dhSessions).length} contact(s)`);
  } catch(e) {
    mlog.warn(`STORAGE    X4DH session load failed: ${e.message}`);
    state.x4dhSessions = {};
  }
}

// Serialised exactly like saveContacts (see "saveContacts() SERIALIZATION"), and
// for the same reason — this was the one writer left without it. Callers fire it
// from many handlers (RK0 stored, RK1 upgrade, peer-key confirmation, retry
// bookkeeping, deferred ack…), several of them without awaiting, so two saves
// regularly overlap. encryptObject snapshots its argument at call time but only
// finishes after async crypto + gzip, and nothing orders those finishes: an
// older, smaller snapshot could land SECOND and overwrite the newer one. The
// damage is invisible until a reload brings back a session at an older stage —
// an RK1 upgrade forgotten, a retired RK0 resurrected, a retry budget reset —
// and the two sides then disagree about which root is current.
// Here every call queues behind the previous one, and the snapshot is taken
// INSIDE the queued step, so each write carries the latest in-memory state at
// the moment it runs — the last write in the queue is always the freshest.
// Resolves once THIS call's write has finished, to true (it landed) or false
// (it failed or was skipped: no key, or persistence halted by selfDestruct).
//
// PERSISTENCE CONTRACT (0.6.5) — session state is key material, and the peer
// acts on what we send. Two rules, in this order of importance:
//   1. SENDER: persist before you send. A packet that depends on a state
//      change (a propose carrying a fresh RK0, an ack built from RK1, a
//      message under a root we just switched to) goes out only after the write
//      that records that change has landed. Otherwise a reload (or a crash)
//      between the send and the write brings back older state while the peer
//      already acts on the newer one — e.g. we forget the RK1 we acked, the
//      initiator sends under it, and nothing we hold can read it.
//   2. RECEIVER: commit only after the packet is authenticated. State changes
//      driven by an inbound packet (confirmX4DHPeerKey, an RK1 upgrade, storing
//      a propose's RK0) happen after the AEAD tag and/or signature check passed,
//      never during trial decryption and never on an unverified packet.
// A failed write used to be logged and forgotten, so every caller carried on as
// if it had landed. Now the result is returned, callers that send act on it,
// and a failed write leaves a mark (x4dhLastSaveOk) that sendFannedX4DH and
// getAuxSendKey — the two places a session key encrypts — check via
// x4dhSessionsDurable(): while memory is ahead of storage we do not encrypt
// under session keys (callers see "no session" and hold/fall back exactly as
// they already do). Receiving is never gated. In memory the session state is
// NOT rolled back on a failed write — receiving keeps working from it, and the
// next successful write persists everything at once.
// R1 (0.8.0) puts two more obligations under these rules. SEND: a chain position is
// spent in memory when taken (takeSendKey) and the packet goes out only after the
// write that records the spend has landed (sendFannedX4DH awaits it) — otherwise a
// reload hands the same position to a different plaintext. RECEIVE: the envelope
// signature is verified BEFORE decryption and a chain only advances for a verified
// packet; the message is saved (saveContacts) BEFORE the session write that records
// its consumed key, and the delivery ack goes out after both. A crash between the two
// writes re-delivers rather than loses; in the other order it would lose the message
// with its key already deleted. (The advance itself happens in memory at decrypt, so an
// unrelated session write inside the processing time of one packet can persist it
// early — a window of milliseconds, accepted.)
let _saveX4DHChain = Promise.resolve();
let x4dhLastSaveOk = true;    // did the most recent write land?
let x4dhLastFailAt = 0;
const X4DH_SAVE_RETRY_MS = 5000;   // after a failed write, how long before a send retries storage (not once per device per message)

function saveX4DHSessions() {
  const run = _saveX4DHChain.then(async () => {
    if (!state.storeKey || persistenceHalted) { x4dhLastSaveOk = false; x4dhLastFailAt = Date.now(); return false; }
    try {
      const encrypted = await encryptObject(state.storeKey, state.x4dhSessions, storeAad("sessions"));
      if (persistenceHalted) { x4dhLastSaveOk = false; x4dhLastFailAt = Date.now(); return false; }   // wiped while we were encrypting — see PERSISTENCE HALT
      localStorage.setItem(state.loc.sessions, JSON.stringify(encrypted));
      x4dhLastSaveOk = true;
      return true;
    } catch(e) {
      x4dhLastSaveOk = false; x4dhLastFailAt = Date.now();
      mlog.err(`STORAGE    X4DH session save failed: ${e.message} — session state is ahead of storage; not encrypting under session keys until a write lands`);
      return false;
    }
  });
  _saveX4DHChain = run.catch(() => {});   // one failed save must not wedge every later one
  return run;
}

// True when what is on disk is what is in memory (as far as we know). Waits for
// queued writes first, so a change whose write is still in flight is judged by
// that write's outcome. If the last write failed, tries once more — but not
// more often than X4DH_SAVE_RETRY_MS.
async function x4dhSessionsDurable() {
  await _saveX4DHChain;
  if (x4dhLastSaveOk) return true;
  if (Date.now() - x4dhLastFailAt < X4DH_SAVE_RETRY_MS) return false;
  return await saveX4DHSessions();
}

function getX4DHSession(contactId, theirDeviceId) {
  return state.x4dhSessions?.[contactId]?.[theirDeviceId] || null;
}

// storeX4DHSessionRK0 fully replaces the session object on every propose
// (both a first-ever bootstrap AND a later retry — see retryX4DHPropose,
// which is just sendX4DHPropose called again). retryAttempts/
// retryExhaustedAt/lastRetryAt are carried forward from whatever was
// already on file rather than reset here — they're per-(contact,device)
// budget bookkeeping, not per-epoch, so a retry that successfully
// re-establishes RK0 must NOT silently zero its own attempt count. A
// brand-new device pair simply has nothing to carry forward (existing
// is undefined), so it starts clean.
/* proposeTs is a high-water mark: handleX4DHPropose refuses any propose that
   is not strictly newer than the one the session was built from. The mark is
   the SENDER's own signed `ts`, so a sender whose clock runs far ahead (or a
   validly signed propose carrying a far-future ts) would push the mark into
   the future and every honest propose afterwards, with a real ts, would look
   stale — that device could not (re)establish a session until real time caught
   up. So the mark is clamped to OUR clock + X4DH_PROPOSE_TS_SKEW_MS, the same
   idea as clampMsgTs / clampRelayTs: a sender can be a little ahead (ordinary
   skew), never far. Worst case a lockout lasts one skew window.
   Missing / non-numeric / non-positive ts becomes "now". The guard also
   bounds what it READS (sessionProposeMark), so a mark stored before this
   clamp existed heals too. That bound is anchored to establishedAt — OUR clock
   when the session was stored, a fixed point — and NOT to the current time:
   "now + skew" slides forward with the clock, so a stale far-future mark
   would stay ahead of every honest propose forever. */
const X4DH_PROPOSE_TS_SKEW_MS = 5 * 60 * 1000;
function clampProposeTs(ts, now = Date.now()) {
  return (Number.isFinite(ts) && ts > 0) ? Math.min(ts, now + X4DH_PROPOSE_TS_SKEW_MS) : now;
}
// The high-water mark the stale-propose guard compares against; null = no mark.
function sessionProposeMark(session) {
  if (!session || session.proposeTs == null) return null;
  const anchor = Number.isFinite(session.establishedAt) && session.establishedAt > 0 ? session.establishedAt : Date.now();
  return clampProposeTs(session.proposeTs, anchor);
}

async function storeX4DHSessionRK0(contactId, theirDeviceId, sessionEpoch, rk0Bytes, initiator, proposeTs) {
  if (!state.x4dhSessions[contactId]) state.x4dhSessions[contactId] = {};
  const existing = state.x4dhSessions[contactId][theirDeviceId];
  // A reset/retry replaces the whole session. Packets the OTHER side already
  // sent under the old generation(s) are still in flight — keep those roots
  // as decrypt-only for X4DH_RETIRED_GRACE_MS instead of discarding them.
  if (existing) await retireX4DHSession(contactId, theirDeviceId, existing);
  state.x4dhSessions[contactId][theirDeviceId] = {
    // proposeTs — the ORIGINATING session:propose packet's own signed
    // `ts` field (the sender's clock), kept separate from establishedAt
    // below (OUR OWN Date.now() at storage time, a different clock
    // entirely) — see handleX4DHPropose's stale-propose guard (X4DH.md
    // §13.2), which deliberately compares sender-clock-to-sender-clock
    // rather than sender-clock-to-our-clock, so ordinary cross-device
    // clock skew can never masquerade as a replay. Defaults to our own
    // clock when the caller is the initiator side (sendX4DHPropose
    // storing the propose WE just sent — "the sender's clock" and "our
    // clock" are the same thing there); the receiving side
    // (handleX4DHPropose) always passes the real msg.ts explicitly.
    sessionEpoch, stage: "rk0", rootKey: rawToBase64(rk0Bytes),
    initiator, establishedAt: Date.now(), upgradedAt: null,
    proposeTs: clampProposeTs(proposeTs),   // clamped to our clock + skew, see clampProposeTs
    // Retry-budget fields (Roadmap.md's automatic-retry design pass) —
    // per-(contact,device), not per-epoch. Carried forward across every
    // overwrite of this object, including a retry's own fresh RK0.
    retryAttempts:    existing?.retryAttempts    || 0,
    retryExhaustedAt: existing?.retryExhaustedAt || null,
    lastRetryAt:      existing?.lastRetryAt      || null,
  };
  // (replaced generations live on in x4dhRetired for the grace window — nothing to evict here)
  const saved = await saveX4DHSessions();   // returned: callers that SEND on the strength of this session must not if it did not land
  mlog.info(`X4DH       RK0 established  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}${saved ? "" : "  (NOT SAVED)"}`);
  // Responder side is send-ready at once (see isSessionSendReady); the initiator's RK0 is not — it waits for the ack.
  if (!initiator) flushHeldMessages(contactId, "session established (responder)");
  return saved;
}

// Guards against upgrading the wrong session — if a session has already
// moved on (a newer propose/reset landed since this ack's sessionEpoch
// was issued), this ack is stale and must not regress it. Full
// staleness/replay hardening beyond this single check is X4DH.md §13.2,
// deliberately deferred past this pass.
// sendStage — which root WE encrypt under from now on (see the key-generation
// block below): "rk1" for the initiator (the ack was built from RK1, so the
// responder provably has it), "rk0" for the responder (it has no proof yet
// that the initiator received the ack — it keeps sending under RK0, which
// the initiator certainly holds, until a message arrives under RK1).
async function upgradeX4DHSessionToRK1(contactId, theirDeviceId, sessionEpoch, rk1Bytes, sendStage = "rk1", ratchetInit = null) {
  const existing = getX4DHSession(contactId, theirDeviceId);
  if (!existing || existing.sessionEpoch !== sessionEpoch) {
    mlog.warn(`X4DH       stale upgrade attempt — no matching rk0 session, dropped  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}`);
    return false;
  }
  // R1: RK0's chains are built NOW, while its root is still on the record — gen 0 stays
  // usable (decrypt always; send too while sendStage is "rk0"). RK1's chains come from the
  // new root, and then NO raw root is kept: a stored session must not be able to re-derive
  // keys that were already used and deleted.
  // R2: gen 1 is a double ratchet. ratchetInit carries the handshake's ephemeral — the
  // initiator passes { theirPub } (the ack's ekPub: its first chain opens at once), the
  // responder { ourPriv, ourPub } (its ack ephemeral becomes its first ratchet key).
  if (existing.stage === "rk0") await ensureGen(existing, 0);
  let G1;
  try { G1 = await buildRatchetGen(rk1Bytes, !!existing.initiator, ratchetInit); }
  catch (e) {
    mlog.warn(`X4DH       RK1 ratchet could not be initialised (${e.message}) — upgrade dropped  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}`);
    return false;
  }
  if (getX4DHSession(contactId, theirDeviceId) !== existing || existing.sessionEpoch !== sessionEpoch) {   // replaced while we awaited
    mlog.warn(`X4DH       stale upgrade attempt — session replaced during the upgrade, dropped  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}`);
    return false;
  }
  if (!existing.gens) existing.gens = {};
  existing.gens[1]    = G1;
  delete existing.rootKey;
  existing.stage      = "rk1";
  existing.sendStage  = sendStage;
  existing.pq         = true;   // RK1 is always derived with the ML-KEM-768 secret (root-v3); loadX4DHSessions drops an rk1 record without this mark
  existing.upgradedAt = Date.now();
  delete existing.pendingAck;   // nothing left to defer — see maybeCompleteDeferredAck
  // A session that reaches RK1 isn't stuck anymore — clear whatever
  // retry bookkeeping it was carrying so a FUTURE unrelated episode of
  // this same device pair getting stuck (post-reset, down the line)
  // starts with a clean budget rather than inheriting an old exhaustion.
  existing.retryAttempts    = 0;
  existing.retryExhaustedAt = null;
  // Returns false when the write failed too (not just when the upgrade was
  // stale): the session IS upgraded in memory — receiving works from it — but a
  // caller about to send something that depends on the upgrade (the responder's
  // session:ack) must not, see the PERSISTENCE CONTRACT at saveX4DHSessions.
  if (!(await saveX4DHSessions())) {
    mlog.err(`X4DH       RK1 reached in memory but NOT SAVED  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)} — nothing is sent on the strength of it until a write lands`);
    return false;
  }
  mlog.info(`X4DH       RK1 upgrade complete  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}`);
  flushHeldMessages(contactId, "session upgraded");   // a session just became send-ready — release anything held for this contact
  return true;
}

/* ── session key material: generations, chains, aux keys (R1, 0.8.0) ──
   A session has up to two GENERATIONS of key material: gen 0 from RK0 (the
   offline-usable stage-1 root) and gen 1 from RK1 (the hybrid upgrade). Each
   generation is built ONCE from its root (buildGen -> lib's deriveChainGen) and
   the raw root is then deleted — a stored session never holds a root that could
   re-derive keys already used and thrown away. The one exception is RK0 while the
   session is still at stage "rk0": the stage-2 upgrade is salted with it, so
   session.rootKey stays until upgradeX4DHSessionToRK1 has run.
     session.gens[0|1] = {
       aux,                              static AES key (base64) — self-backup traffic only, see getAuxSendKey
       s: { k, n, tk },                  SEND chain: next chain key, next position, tag key
       r: { k, n, tk, sk, seen },        RECEIVE chain: next chain key, next expected position, tag key,
                                         sk   = skipped message keys [[i, mk, ts], ...] (newest CHAIN_SKIP_KEEP,
                                                dropped after CHAIN_SKIP_TTL_MS = the relay buffer's lifetime),
                                         seen = last CHAIN_SEEN_KEEP consumed positions [[i, iv], ...]
     }
     session.stage    — "rk0" | "rk1": which generation is CURRENT (newest)
     session.sendStage— "rk0" | "rk1": which generation we SEND under
   Direction: the initiator's send chain is the responder's receive chain and the
   other way round (buildGen picks by session.initiator).

   Pass 1 derived ONE key per (contact, device) from the session's current root.
   That lost packets whenever the two sides disagreed, for a moment, about which
   root was current:
     - the responder upgrades to RK1 BEFORE its ack is delivered, so the
       initiator's RK0-keyed messages (sent meanwhile) were undecryptable,
       and the responder's RK1-keyed ones were undecryptable to the
       initiator (still at RK0);
     - a lost or late ack (the initiator drops its ephemeral after 60s)
       left the pair permanently desynced until the stuck-retry;
     - a reset replaced the session wholesale, so anything the peer had
       already sent under the old keys was lost.
   Rule: SEND under the newest generation the peer has demonstrably reached,
   DECRYPT under every generation still alive. The initiator sends under gen 1 as
   soon as the ack lands (the ack was built from RK1). The responder keeps sending
   under gen 0 until a VERIFIED message from that device decrypts under gen 1 —
   proof the initiator upgraded — then switches (confirmX4DHPeerKey) and retires
   gen 0. A lost ack therefore no longer desyncs anything: both sides simply stay
   on gen 0, which both hold, until the retry.
   Generations that are replaced (a reset) or retired (gen 0 after confirmation) go
   to x4dhRetired for X4DH_RETIRED_GRACE_MS: decrypt-only, memory-only — never
   persisted, so a reload drops them (forward secrecy over in-flight-across-a-reload
   packets). Their receive chains travel with them, skipped keys included.

   WHAT TO CALL WHEN
     takeSendKey          spend the next position of a send chain (memory), return its key + header.
                          The caller persists BEFORE sending (rule 1 below).
     decryptIncomingMessage / tryChainCandidate
                          receive side; advances a receive chain only for a packet whose envelope
                          signature verified (rule 2), and only after its AEAD tag passed.
     getAuxSendKey / getAuxDecryptKeys
                          the static per-session key for traffic that has no chain header.
   All chain reads/writes of one session go through withChainLock — a position must
   never be spent twice, and two concurrent receives must not both advance the chain.

   RECOVERY. A session whose chains have drifted apart (a peer restored an old profile,
   a position was lost to a crash) shows up as authenticated packets we cannot read:
   the signature verifies and the tag matches this chain, but the AEAD fails, or the
   position is one we already consumed with a DIFFERENT iv (a rewound sender re-using
   a position — the same position with the SAME iv is just a replay and is dropped
   quietly). CHAIN_STRIKE_LIMIT of those in a row drop the session (dropX4DHSession);
   the ordinary re-establishment paths take over. Strikes are memory-only and reset by
   any packet that decrypts.
── */
const X4DH_RETIRED_GRACE_MS = 120_000;
const CHAIN_MAX_FORWARD  = 2000;              // how far past our receive position a header may point (KDF steps per packet, worst case); a real gap is relay eviction, never this big
const CHAIN_SKIP_KEEP    = 100;               // skipped message keys kept per receive chain (the newest)
const CHAIN_SKIP_TTL_MS  = 24 * 3600 * 1000;  // = the relay's message buffer lifetime: a key older than that can never be needed
const CHAIN_SEEN_KEEP    = 32;                // consumed positions remembered with their iv (replay vs rewound sender)
const CHAIN_STRIKE_LIMIT = 3;                 // consecutive authenticated-but-unreadable packets before the session is dropped

const auxKeyCache      = new Map();   // aux (base64) -> CryptoKey — memory only
const x4dhRetired      = new Map();   // "contactId:deviceId" -> [{ g, G, retiredAt }] — memory only
const x4dhChainStrikes = new Map();   // "contactId:deviceId" -> consecutive unreadable authenticated packets — memory only
const _chainLocks      = new Map();   // "contactId:deviceId" -> tail of that session's operation queue

function withChainLock(key, fn) {
  const prev = _chainLocks.get(key) || Promise.resolve();
  const run  = prev.then(fn);
  const tail = run.then(() => {}, () => {});   // one failed step must not wedge the queue
  _chainLocks.set(key, tail);
  tail.then(() => { if (_chainLocks.get(key) === tail) _chainLocks.delete(key); });
  return run;
}

// One generation's stored form, from its root. weAreInitiator picks which chain is ours to send on.
async function buildGen(rootBytes, weAreInitiator) {
  const d  = await deriveChainGen(rootBytes);
  const sd = weAreInitiator ? "i2r" : "r2i", rd = weAreInitiator ? "r2i" : "i2r";
  const G = {
    aux: rawToBase64(d.aux),
    s: { k: rawToBase64(d.ck[sd]), n: 0, tk: rawToBase64(d.tk[sd]) },
    r: { k: rawToBase64(d.ck[rd]), n: 0, tk: rawToBase64(d.tk[rd]), sk: [], seen: [] },
  };
  d.aux.fill(0); d.ck.i2r.fill(0); d.ck.r2i.fill(0); d.tk.i2r.fill(0); d.tk.r2i.fill(0);
  return G;
}

/* ── generation 1 = double ratchet (R2, 0.9.0) ──
   Gen 1 differs from gen 0 in what it stores. Besides aux it holds, per direction, a chain
   that may not exist yet, and the DH-ratchet state:
     s: { k, n, tk, ntk }            SEND chain. k/tk are null until the first chain of this
                                     direction opens. ntk = the tag key the NEXT chain we open
                                     will carry (it came out of the previous step, or the root).
     r: { dh, k, n, tk, ntk,         RECEIVE chain. dh = the peer's ratchet public key this chain
          sk, seen, old }            belongs to (null before its first chain). ntk = the tag key the
                                     peer's NEXT chain will carry — it recognises a new chain by
                                     tag alone, before any DH is computed.
                                     sk   = skipped message keys [[i, mk, ts, dh], ...]
                                     seen = consumed positions [[i, iv, dh], ...]
                                     old  = [[dh, tk], ...] the last R2_OLD_CHAINS_KEEP finished
                                            chains' tag keys: late packets, and a REWOUND peer re-using
                                            an old chain, stay recognisable (a strike, not silence)
     dr: { rr, ours: {priv, pub},    root-ratchet key; our current ratchet key pair (priv is null once
           theirPub, pn,             it has been spent on a receive step — a send step is then owed);
           sSteps, rSteps }          the peer's latest ratchet public key; the length of our previous
                                     send chain (goes in the header); step counters (diagnostics)
   Chain/ratchet mutations all happen under withChainLock, send and receive alike. */
const R2_OLD_CHAINS_KEEP = 5;

// gen 1 from its root. init is { theirPub } (initiator: the ack's ephemeral — opens our first
// chain at once) or { ourPriv, ourPub } (responder: the ack ephemeral is our first ratchet key,
// and we have no send chain until the initiator's first chain arrives).
async function buildRatchetGen(rootBytes, weAreInitiator, init) {
  if (!init) throw new Error("no ratchet init");
  const d  = await deriveRatchetGen1(rootBytes);
  const sd = weAreInitiator ? "i2r" : "r2i", rd = weAreInitiator ? "r2i" : "i2r";
  const G = {
    aux: rawToBase64(d.aux),
    s:  { k: null, n: 0, tk: null, ntk: rawToBase64(d.tk[sd]) },
    r:  { dh: null, k: null, n: 0, tk: null, ntk: rawToBase64(d.tk[rd]), sk: [], seen: [], old: [] },
    dr: { rr: rawToBase64(d.rr), ours: null, theirPub: null, pn: 0, sSteps: 0, rSteps: 0 },
  };
  try {
    if (weAreInitiator) {
      if (!(init.theirPub instanceof Uint8Array) || init.theirPub.length !== 32) throw new Error("bad peer ratchet key");
      const fresh = generateX25519Ephemeral();
      const dhOut = x25519.getSharedSecret(fresh.priv, init.theirPub);   // throws on a low-order key
      const kd = await ratchetKdf(d.rr, dhOut);
      G.s  = { k: rawToBase64(kd.ck), n: 0, tk: G.s.ntk, ntk: rawToBase64(kd.ntk) };
      G.dr.rr       = rawToBase64(kd.rr);
      G.dr.ours     = { priv: rawToBase64(fresh.priv), pub: rawToBase64(fresh.pub) };
      G.dr.theirPub = rawToBase64(init.theirPub);
      G.dr.sSteps   = 1;
      dhOut.fill(0); fresh.priv.fill(0); kd.rr.fill(0); kd.ck.fill(0); kd.ntk.fill(0);
    } else {
      if (!(init.ourPriv instanceof Uint8Array) || !(init.ourPub instanceof Uint8Array) || init.ourPriv.length !== 32 || init.ourPub.length !== 32) throw new Error("bad own ratchet key");
      G.dr.ours = { priv: rawToBase64(init.ourPriv), pub: rawToBase64(init.ourPub) };
    }
  } finally {
    d.aux.fill(0); d.rr.fill(0); d.tk.i2r.fill(0); d.tk.r2i.fill(0);
  }
  return G;
}

// A stored generation that is not the shape buildGen / buildRatchetGen makes is unusable —
// see loadX4DHSessions. Gen 1 must be a ratchet generation (an R1-shaped gen 1 is a hard cutover).
function genShapeOk(G, g) {
  if (!isPlainObject(G) || typeof G.aux !== "string") return false;
  const nullOrStr = (v) => v === null || typeof v === "string";
  if (g === 1) {
    const chain = (c, recv) => isPlainObject(c) && nullOrStr(c.k) && nullOrStr(c.tk) && typeof c.ntk === "string" &&
      Number.isInteger(c.n) && c.n >= 0 &&
      (!recv || (nullOrStr(c.dh) && Array.isArray(c.sk) && Array.isArray(c.seen) && Array.isArray(c.old)));
    const dr = G.dr;
    return isPlainObject(dr) && typeof dr.rr === "string" && Number.isInteger(dr.pn) && dr.pn >= 0 && nullOrStr(dr.theirPub) &&
      isPlainObject(dr.ours) && typeof dr.ours.pub === "string" && nullOrStr(dr.ours.priv) &&
      chain(G.s, false) && chain(G.r, true);
  }
  const chain = (c, recv) => isPlainObject(c) && typeof c.k === "string" && typeof c.tk === "string" &&
    Number.isInteger(c.n) && c.n >= 0 && (!recv || (Array.isArray(c.sk) && Array.isArray(c.seen)));
  return !G.dr && chain(G.s, false) && chain(G.r, true);
}

const x4dhCurGen  = (s) => s.stage === "rk1" ? 1 : 0;
// the generation WE encrypt under
function x4dhSendGen(s) {
  return (s.stage === "rk1" && s.sendStage === "rk0" && s.gens?.[0]) ? 0 : x4dhCurGen(s);
}

// Generation g of this session, built now if it only exists as a root (gen 0 at stage rk0).
async function ensureGen(s, g) {
  if (s.gens?.[g]) return s.gens[g];
  if (g === 0 && s.stage === "rk0" && typeof s.rootKey === "string") {
    const G = await buildGen(base64ToRaw(s.rootKey), !!s.initiator);
    if (!s.gens) s.gens = {};
    return s.gens[0] || (s.gens[0] = G);   // another caller may have built it while we awaited
  }
  return null;
}

async function auxKeyFor(G) {
  let k = auxKeyCache.get(G.aux);
  if (!k) { k = await importEncKey(base64ToRaw(G.aux)); auxKeyCache.set(G.aux, k); }
  return k;
}

function retireGen(contactId, theirDeviceId, g, G) {
  if (!G) return;
  const key  = `${contactId}:${theirDeviceId}`;
  const list = x4dhRetired.get(key) || [];
  if (!list.some(r => r.G === G)) list.push({ g, G, retiredAt: Date.now() });
  x4dhRetired.set(key, list);
}

// Every generation of a session that is being replaced goes to the decrypt-only grace.
async function retireX4DHSession(contactId, theirDeviceId, s) {
  await ensureGen(s, 0);
  for (const [g, G] of Object.entries(s.gens || {})) retireGen(contactId, theirDeviceId, Number(g), G);
}

function purgeRetiredX4DHGens() {
  const now = Date.now();
  for (const [key, list] of x4dhRetired) {
    const keep = list.filter(r => now - r.retiredAt <= X4DH_RETIRED_GRACE_MS);
    for (const r of list) if (!keep.includes(r)) auxKeyCache.delete(r.G.aux);
    if (keep.length) x4dhRetired.set(key, keep); else x4dhRetired.delete(key);
  }
}
setInterval(purgeRetiredX4DHGens, 30_000);   // so a retired key doesn't outlive its grace just because nothing decrypted lately

// Every generation a packet from this device could legitimately be under, most
// likely first: the current one, the retained gen 0, then recently retired ones
// (newest first). label tells the caller which one matched — "current" is what
// confirmX4DHPeerKey keys off. onlyGen narrows to the generation a chain header names.
async function x4dhGenCandidates(contactId, theirDeviceId, onlyGen) {
  purgeRetiredX4DHGens();
  const out = [];
  const s = getX4DHSession(contactId, theirDeviceId);
  if (s) {
    if (x4dhCurGen(s) === 1) {
      if (s.gens?.[1]) out.push({ G: s.gens[1], g: 1, label: "current" });
      if (s.gens?.[0]) out.push({ G: s.gens[0], g: 0, label: "prev-rk0" });
    } else {
      const G0 = await ensureGen(s, 0);
      if (G0) out.push({ G: G0, g: 0, label: "current" });
    }
  }
  for (const r of [...(x4dhRetired.get(`${contactId}:${theirDeviceId}`) || [])].reverse()) out.push({ G: r.G, g: r.g, label: "retired" });
  return onlyGen === undefined ? out : out.filter(c => c.g === onlyGen);
}

/* ── aux keys: traffic with no chain header ──
   Self-backup pushes (sync:backup_push) and their acks / the discovery ack are
   not app:message — they carry no header, so there is no position to ratchet.
   They keep a STATIC per-session key derived from the generation's root (what
   every message used before R1). That is a known, deliberate gap: such a blob is
   readable by whoever later obtains the session state, exactly as before — see
   known-limitations.md. They are sent under the send generation and decrypted under
   every live one.
   Also null while session state is not durable (see the PERSISTENCE CONTRACT at
   saveX4DHSessions); callers already treat null as "no usable session". */
let x4dhNotDurableLoggedAt = 0;
function logSessionsNotDurable() {
  if (Date.now() - x4dhNotDurableLoggedAt > 30_000) {
    x4dhNotDurableLoggedAt = Date.now();
    mlog.warn(`X4DH       session state could not be saved — not sending under session keys until storage works (held messages retry on the next tick)`);
  }
}
async function getAuxSendKey(contactId, theirDeviceId) {
  const session = getX4DHSession(contactId, theirDeviceId);
  if (!session) return null;
  if (!(await x4dhSessionsDurable())) { logSessionsNotDurable(); return null; }
  const G = await ensureGen(session, x4dhSendGen(session));
  return G ? auxKeyFor(G) : null;
}
async function getAuxDecryptKeys(contactId, theirDeviceId) {
  const out = [], seen = new Set();
  for (const { G, label } of await x4dhGenCandidates(contactId, theirDeviceId)) {
    if (seen.has(G.aux)) continue;
    seen.add(G.aux);
    out.push({ key: await auxKeyFor(G), label });
  }
  return out;
}

/* ── SEND: spend one chain position ──
   Advances the send chain in memory and returns { mk, hdr } — the message key
   (zero it after use) and the { g, i, t } header for the blob. The position is
   spent from this moment; if the packet is then never sent, the receiver simply
   sees a gap (it keeps the skipped key for CHAIN_SKIP_TTL_MS). What must NEVER
   happen is the opposite — a packet going out while the advance exists only in
   memory: a reload would hand the same position to a different plaintext under the
   same key, and the peer, who already deleted that key, could not read it.
   So sendFannedX4DH takes keys for ALL its targets, then awaits ONE
   saveX4DHSessions, and only then puts anything on the wire (rule 1). */
async function takeSendKey(contactId, theirDeviceId) {
  const s = getX4DHSession(contactId, theirDeviceId);
  if (!s) return null;
  return withChainLock(`${contactId}:${theirDeviceId}`, async () => {
    if (getX4DHSession(contactId, theirDeviceId) !== s) return null;   // replaced or dropped while we queued
    const g = x4dhSendGen(s);
    const G = await ensureGen(s, g);
    if (!G) return null;
    if (G.dr) return takeRatchetSendKey(contactId, theirDeviceId, G);   // generation 1: double ratchet (R2)
    const i = G.s.n;
    if (!chainIndexOk(i)) return null;
    const { mk, next } = await chainStep(base64ToRaw(G.s.k));
    const t = await chainTag(base64ToRaw(G.s.tk), i);
    G.s.k = rawToBase64(next); G.s.n = i + 1;   // both fields together, nothing awaited in between
    next.fill(0);
    return { mk, hdr: { g, i, t } };
  });
}

/* ── SEND, generation 1 (R2): a DH step when one is owed, then one position ──
   A send step is owed when we have no send chain yet (the responder before it has heard from the
   initiator) or when our ratchet key has been spent on a receive step (we received a new chain
   from the peer since our last send) — the alternation that gives the ratchet its healing.
   The step: a fresh X25519 pair, DH against the peer's latest ratchet key, KDF to the new chain.
   All of it is applied to the stored state in one synchronous stretch, so a snapshot of the
   session never shows half a step. Like the position itself, the step exists only in memory
   until sendFannedX4DH's awaited save (rule 1): the new private key must not be lost to a reload
   after a packet carrying its public half has gone out.
   Returns null when no chain can be opened yet (nothing heard from the peer). */
async function takeRatchetSendKey(contactId, theirDeviceId, G) {
  const dr = G.dr;
  if (G.s.k === null || dr.ours.priv === null) {
    if (!dr.theirPub) return null;
    const fresh = generateX25519Ephemeral();
    let dhOut;
    try { dhOut = x25519.getSharedSecret(fresh.priv, base64ToRaw(dr.theirPub)); }
    catch (e) { fresh.priv.fill(0); mlog.warn(`X4DH       R2 send step failed (${e.message})  ${pid(contactId, { deviceId: theirDeviceId })}`); return null; }
    const kd = await ratchetKdf(base64ToRaw(dr.rr), dhOut);
    dhOut.fill(0);
    const pn = G.s.k === null ? 0 : G.s.n;                 // positions the chain we are leaving had
    G.s = { k: rawToBase64(kd.ck), n: 0, tk: G.s.ntk, ntk: rawToBase64(kd.ntk) };
    dr.rr   = rawToBase64(kd.rr);
    dr.ours = { priv: rawToBase64(fresh.priv), pub: rawToBase64(fresh.pub) };
    dr.pn   = pn;
    dr.sSteps = (dr.sSteps | 0) + 1;
    fresh.priv.fill(0); kd.rr.fill(0); kd.ck.fill(0); kd.ntk.fill(0);
    mlog.info(`X4DH       R2 send step  ${pid(contactId, { deviceId: theirDeviceId })}  new chain #${dr.sSteps}  prev chain had ${pn}  dh=${dr.ours.pub.slice(0, 6)}`);
  }
  const i = G.s.n;
  if (!chainIndexOk(i)) return null;
  const { mk, next } = await chainStep(base64ToRaw(G.s.k));
  const t = await chainTag(base64ToRaw(G.s.tk), i);
  G.s.k = rawToBase64(next); G.s.n = i + 1;   // both fields together, nothing awaited in between
  next.fill(0);
  return { mk, hdr: { g: 1, i, t, dh: dr.ours.pub, pn: dr.pn } };
}

/* ── RECEIVE: one candidate chain ──
   Result status:
     "nomatch"  the header's tag is not this chain's: not our sender (cheap, no KDF)
     "ok"       decrypted; `dirty` = the chain was advanced (commit was true)
     "consumed" the position was already used and is not in the skipped store;
                `replay` = same iv as the one we consumed (a re-delivery), else a
                rewound sender
     "toofar"   more than CHAIN_MAX_FORWARD ahead
     "aead"     tag matched, position reachable, but the ciphertext does not open
   commit=false (the envelope signature did not verify) decrypts from a COPY and
   changes nothing — see rule 2 of the PERSISTENCE CONTRACT. */
function pruneSkipped(r) {
  const cutoff = Date.now() - CHAIN_SKIP_TTL_MS;
  if (r.sk.some(e => !(e[2] >= cutoff))) r.sk = r.sk.filter(e => e[2] >= cutoff);
}
function noteSeen(r, i, iv) {
  r.seen.push([i, iv]);
  while (r.seen.length > CHAIN_SEEN_KEEP) r.seen.shift();
}
async function tryChainCandidate(G, h, blob, aad, commit) {
  if (G.dr) return tryRatchetCandidate(G, h, blob, aad, commit);   // generation 1 (R2)
  const r = G.r;
  if ((await chainTag(base64ToRaw(r.tk), h.i)) !== h.t) return { status: "nomatch" };
  pruneSkipped(r);

  if (h.i < r.n) {                                   // already passed: skipped (key kept) or consumed (key gone)
    const at = r.sk.findIndex(e => e[0] === h.i);
    if (at < 0) {
      const seen = r.seen.find(e => e[0] === h.i);
      return { status: "consumed", replay: !!seen && seen[1] === blob.iv };
    }
    const mk = base64ToRaw(r.sk[at][1]);
    let plain;
    try { plain = await decryptChainMessage(mk, blob, aad); }
    catch (e) { return { status: "aead" }; }
    finally { mk.fill(0); }
    if (commit) { r.sk.splice(at, 1); noteSeen(r, h.i, blob.iv); }
    return { status: "ok", plain, dirty: !!commit };
  }

  if (h.i - r.n > CHAIN_MAX_FORWARD) return { status: "toofar" };
  let ck = base64ToRaw(r.k), n = r.n;
  const skipped = [];                                // only the newest CHAIN_SKIP_KEEP are worth keeping
  while (n < h.i) {
    const st = await chainStep(ck);
    skipped.push([n, st.mk]);
    if (skipped.length > CHAIN_SKIP_KEEP) skipped.shift()[1].fill(0);
    ck = st.next; n++;
  }
  const st = await chainStep(ck);
  let plain;
  try { plain = await decryptChainMessage(st.mk, blob, aad); }
  catch (e) { skipped.forEach(([, mk]) => mk.fill(0)); return { status: "aead" }; }
  finally { st.mk.fill(0); }
  if (commit) {
    const now = Date.now();
    r.k = rawToBase64(st.next); r.n = h.i + 1;
    for (const [i, mk] of skipped) r.sk.push([i, rawToBase64(mk), now]);
    while (r.sk.length > CHAIN_SKIP_KEEP) r.sk.shift();
    noteSeen(r, h.i, blob.iv);
  }
  skipped.forEach(([, mk]) => mk.fill(0));
  return { status: "ok", plain, dirty: !!commit };
}

/* ── RECEIVE, generation 1 (R2) ──
   Same result statuses as tryChainCandidate, plus
     "bad"   the header is internally impossible (a second new chain before we have sent, a previous
             chain shorter than what we already consumed, a DH that fails): counts as unreadable.
   Where a packet can belong, tried in this order (each guarded by its TAG, so a packet that is not
   ours costs one HMAC and nothing else):
     (a) the chain we are receiving on now      h.dh === r.dh, tag under r.tk
     (b) a finished chain we still keep         h.dh in r.old, tag under that chain's tk — only skipped
                                                keys / replays; it can never advance anything
     (c) the peer's NEXT chain                  tag under r.ntk (known before the chain exists) — the only
                                                case that runs a DH step, and only after the tag matched
   commit=false (the envelope signature did not verify) computes on locals and changes nothing, exactly
   as in R1: a DH step is taken, and the state replaced, only for a verified AND authenticated packet. */
function trimSkippedR2(r) {
  const live = new Set([r.dh, ...r.old.map(e => e[0])]);
  r.sk = r.sk.filter(e => live.has(e[3]));            // a chain we can no longer tag-match has unreachable keys
  while (r.sk.length > CHAIN_SKIP_KEEP) r.sk.shift();
}
function noteSeenR2(r, i, iv, dh) {
  r.seen.push([i, iv, dh]);
  while (r.seen.length > CHAIN_SEEN_KEEP) r.seen.shift();
}
// From chain key ck at position n, derive forward to position i and open the packet there.
// Returns { status:"ok", plain, next, skipped:[[pos, mk]] } — the caller owns (and zeroes) the arrays.
async function openAheadR2(ckB64, n, i, blob, aad) {
  if (i - n > CHAIN_MAX_FORWARD) return { status: "toofar" };
  let ck = base64ToRaw(ckB64), cur = n;
  const skipped = [];                                 // only the newest CHAIN_SKIP_KEEP are worth keeping
  while (cur < i) {
    const st = await chainStep(ck);
    skipped.push([cur, st.mk]);
    if (skipped.length > CHAIN_SKIP_KEEP) skipped.shift()[1].fill(0);
    ck.fill(0); ck = st.next; cur++;
  }
  const st = await chainStep(ck);
  ck.fill(0);
  let plain;
  try { plain = await decryptChainMessage(st.mk, blob, aad); }
  catch (e) { skipped.forEach(([, mk]) => mk.fill(0)); st.next.fill(0); return { status: "aead" }; }
  finally { st.mk.fill(0); }
  return { status: "ok", plain, next: st.next, skipped };
}
// A position of a chain we hold state for that has already been passed: a skipped key, or consumed.
async function recvLateR2(r, h, blob, aad, commit) {
  const at = r.sk.findIndex(e => e[3] === h.dh && e[0] === h.i);
  if (at < 0) {
    const seen = r.seen.find(e => e[2] === h.dh && e[0] === h.i);
    return { status: "consumed", replay: !!seen && seen[1] === blob.iv };
  }
  const mk = base64ToRaw(r.sk[at][1]);
  let plain;
  try { plain = await decryptChainMessage(mk, blob, aad); }
  catch (e) { return { status: "aead" }; }
  finally { mk.fill(0); }
  if (commit) { r.sk.splice(at, 1); noteSeenR2(r, h.i, blob.iv, h.dh); }
  return { status: "ok", plain, dirty: !!commit };
}
async function recvCurrentR2(r, h, blob, aad, commit) {
  if (h.i < r.n) return recvLateR2(r, h, blob, aad, commit);
  const o = await openAheadR2(r.k, r.n, h.i, blob, aad);
  if (o.status !== "ok") return { status: o.status };
  if (commit) {
    const now = Date.now();
    r.k = rawToBase64(o.next); r.n = h.i + 1;
    for (const [i, mk] of o.skipped) r.sk.push([i, rawToBase64(mk), now, h.dh]);
    trimSkippedR2(r);
    noteSeenR2(r, h.i, blob.iv, h.dh);
  }
  o.next.fill(0); o.skipped.forEach(([, mk]) => mk.fill(0));
  return { status: "ok", plain: o.plain, dirty: !!commit };
}
async function recvNewChainR2(G, h, blob, aad, commit) {
  const r = G.r, dr = G.dr;
  // We owe a send step (our ratchet key is spent): the peer cannot legitimately open yet another chain.
  if (dr.ours.priv === null) return { status: "bad" };
  // Keys for whatever the peer sent on its previous chain that we have not seen: positions r.n .. pn-1.
  const stash = [];
  if (r.k !== null) {
    if (h.pn < r.n) return { status: "bad" };
    if (h.pn - r.n > CHAIN_MAX_FORWARD) return { status: "toofar" };
    let ck = base64ToRaw(r.k), cur = r.n;
    while (cur < h.pn) {
      const st = await chainStep(ck);
      stash.push([cur, st.mk]);
      if (stash.length > CHAIN_SKIP_KEEP) stash.shift()[1].fill(0);
      ck.fill(0); ck = st.next; cur++;
    }
    ck.fill(0);
  }
  const zeroStash = () => stash.forEach(([, mk]) => mk.fill(0));
  let dhOut;
  try { dhOut = x25519.getSharedSecret(base64ToRaw(dr.ours.priv), base64ToRaw(h.dh)); }
  catch (e) { zeroStash(); return { status: "bad" }; }
  const kd = await ratchetKdf(base64ToRaw(dr.rr), dhOut);
  dhOut.fill(0);
  const o = await openAheadR2(rawToBase64(kd.ck), 0, h.i, blob, aad);
  kd.ck.fill(0);
  if (o.status !== "ok") { zeroStash(); kd.rr.fill(0); kd.ntk.fill(0); return { status: o.status }; }
  if (commit) {
    const now = Date.now();
    if (r.dh !== null) {                                  // the chain we are leaving: keep its tag key, and the keys we derived for it
      r.old.push([r.dh, r.tk]);
      while (r.old.length > R2_OLD_CHAINS_KEEP) r.old.shift();
      for (const [i, mk] of stash) r.sk.push([i, rawToBase64(mk), now, r.dh]);
    }
    const tk = r.ntk;
    r.dh = h.dh; r.k = rawToBase64(o.next); r.n = h.i + 1; r.tk = tk; r.ntk = rawToBase64(kd.ntk);
    for (const [i, mk] of o.skipped) r.sk.push([i, rawToBase64(mk), now, h.dh]);
    trimSkippedR2(r);
    noteSeenR2(r, h.i, blob.iv, h.dh);
    dr.rr       = rawToBase64(kd.rr);
    dr.theirPub = h.dh;
    dr.ours     = { priv: null, pub: dr.ours.pub };       // spent: the next send opens a chain with a fresh key
    dr.rSteps   = (dr.rSteps | 0) + 1;
  }
  zeroStash(); kd.rr.fill(0); kd.ntk.fill(0); o.next.fill(0); o.skipped.forEach(([, mk]) => mk.fill(0));
  return { status: "ok", plain: o.plain, dirty: !!commit, stepped: !!commit };
}
async function tryRatchetCandidate(G, h, blob, aad, commit) {
  const r = G.r;
  pruneSkipped(r);
  if (r.dh !== null && h.dh === r.dh) {                                           // (a)
    if ((await chainTag(base64ToRaw(r.tk), h.i)) !== h.t) return { status: "nomatch" };
    return recvCurrentR2(r, h, blob, aad, commit);
  }
  const old = r.old.find(e => e[0] === h.dh);                                      // (b)
  if (old) {
    if ((await chainTag(base64ToRaw(old[1]), h.i)) !== h.t) return { status: "nomatch" };
    return recvLateR2(r, h, blob, aad, commit);
  }
  if ((await chainTag(base64ToRaw(r.ntk), h.i)) !== h.t) return { status: "nomatch" };   // (c)
  return recvNewChainR2(G, h, blob, aad, commit);
}

// A verified message from this device just decrypted under our CURRENT generation
// (gen 1): it provably holds RK1. Switch to sending under gen 1 (responder) and
// retire the retained gen 0 (both sides) into the decrypt-only grace.
// Callers must be past the authentication of the packet that proves it (AEAD
// under the CURRENT generation, plus the signature where the packet has one) — rule 2
// of the PERSISTENCE CONTRACT. The switch is applied in memory at once (so the
// very next send already uses gen 1) and the write is AWAITED: until it lands,
// nothing is encrypted under session keys (rule 1), because a reload would
// otherwise bring back "sending under gen 0" while the peer has already retired it.
async function confirmX4DHPeerKey(contactId, theirDeviceId) {
  const s = getX4DHSession(contactId, theirDeviceId);
  if (!s || s.stage !== "rk1") return false;
  const switching = s.sendStage === "rk0";
  if (!switching && !s.gens?.[0]) return false;
  if (s.gens?.[0]) { retireGen(contactId, theirDeviceId, 0, s.gens[0]); delete s.gens[0]; }
  s.sendStage = "rk1";
  const saved = await saveX4DHSessions();
  mlog.info(`X4DH       peer confirmed RK1 — ${switching ? "now sending under RK1, " : ""}RK0 retired (decrypt-only grace ${X4DH_RETIRED_GRACE_MS / 1000}s)  ${pid(contactId, { deviceId: theirDeviceId })}${saved ? "" : "  (NOT SAVED)"}`);
  return saved;
}

// Forget one device's session for good: stored record, retired generations, strikes,
// cached keys. What follows is the ordinary recovery — see recoverDroppedSession.
async function dropX4DHSession(contactId, theirDeviceId, reason) {
  const devs = state.x4dhSessions?.[contactId];
  const s = devs?.[theirDeviceId];
  if (!s) return false;
  for (const G of Object.values(s.gens || {})) auxKeyCache.delete(G.aux);
  for (const r of x4dhRetired.get(`${contactId}:${theirDeviceId}`) || []) auxKeyCache.delete(r.G.aux);
  delete devs[theirDeviceId];
  x4dhRetired.delete(`${contactId}:${theirDeviceId}`);
  x4dhChainStrikes.delete(`${contactId}:${theirDeviceId}`);
  const saved = await saveX4DHSessions();
  mlog.warn(`X4DH       session dropped (${reason})  ${pid(contactId, { deviceId: theirDeviceId })}${saved ? "" : "  (NOT SAVED)"}`);
  return saved;
}

// After a drop WE caused (not the × button, which leaves this to the next packet):
// the fixed initiator proposes at once (the peer's endpoint is already known); a
// responder sends a HELLO whose session list no longer names the device, which makes
// the initiator re-propose (see "HELLO session list"). A self-pair responder has no
// HELLO to send and waits for its sibling's own traffic.
function recoverDroppedSession(contactId, theirDeviceId) {
  if (isFixedInitiator(contactId, theirDeviceId)) maybeTriggerX4DHPropose(contactId, theirDeviceId);
  else if (contactId !== state.publicId) sendHello(contactId, "chain desync", 0).catch(e => mlog.warn(`HELLO      after session drop failed: ${e.message}`));
}

async function registerChainStrike(contactId, theirDeviceId, why) {
  const key = `${contactId}:${theirDeviceId}`;
  const n = (x4dhChainStrikes.get(key) || 0) + 1;
  if (n < CHAIN_STRIKE_LIMIT) {
    x4dhChainStrikes.set(key, n);
    mlog.warn(`X4DH       authenticated packet we cannot read (${why}) — strike ${n}/${CHAIN_STRIKE_LIMIT}  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }
  await dropX4DHSession(contactId, theirDeviceId, `chains out of step: ${n} authenticated packets in a row we cannot read (${why})`);
  recoverDroppedSession(contactId, theirDeviceId);
}

// Counters and flags ONLY — the one thing the conversation info panel may show of a
// chain. Never key material, never the session object.
function x4dhChainInfo(contactId, theirDeviceId) {
  const s = getX4DHSession(contactId, theirDeviceId);
  if (!s?.gens) return null;
  const cur = s.gens[x4dhCurGen(s)], snd = s.gens[x4dhSendGen(s)];
  if (!cur || !snd) return null;
  const info = { gen: x4dhSendGen(s), sendN: snd.s.n, recvN: cur.r.n, skipped: cur.r.sk.length, keepsRk0: x4dhCurGen(s) === 1 && !!s.gens[0] };
  // R2 counters, for the log/test feedback: DH steps taken on each side, whether a send step is owed
  if (snd.dr) { info.sSteps = snd.dr.sSteps | 0; info.rSteps = snd.dr.rSteps | 0; info.stepOwed = snd.dr.ours.priv === null; info.oldChains = cur.r.old?.length | 0; }
  return info;
}

// Sessions from before R1 hold raw roots (rootKey, rk0Root) instead of generations. They
// are converted in place at load — the derivation is deterministic and the same on both
// sides, so no handshake is needed — and the raw roots are deleted. A session that is
// not in a usable shape after this is dropped (it is re-established the ordinary way).
async function migrateSessionsToChains() {
  let converted = 0, dropped = 0, r2Cutover = 0;
  for (const devs of Object.values(state.x4dhSessions)) {
    if (!isPlainObject(devs)) continue;
    for (const [did, s] of Object.entries(devs)) {
      if (!isPlainObject(s)) { delete devs[did]; dropped++; continue; }
      if (s.gens && !isPlainObject(s.gens)) delete s.gens;
      // R2 hard cutover: a gen 1 that is not a ratchet generation (an R1 symmetric chain) cannot be
      // converted — there is no handshake ephemeral left to open a ratchet with. It is deleted here,
      // the session below is then dropped as unusable, and the ordinary propose/HELLO path rebuilds it.
      for (const g of Object.keys(s.gens || {})) {
        if (!genShapeOk(s.gens[g], Number(g))) { if (Number(g) === 1) r2Cutover++; delete s.gens[g]; }
      }
      if (s.stage === "rk1" && (s.rootKey || s.rk0Root)) {
        // pre-R1 record (raw roots): gen 0 can still be built; gen 1 cannot (see above), so such a session is dropped below
        if (!s.gens) s.gens = {};
        if (typeof s.rk0Root === "string" && !s.gens[0]) s.gens[0] = await buildGen(base64ToRaw(s.rk0Root), !!s.initiator);
        delete s.rootKey; delete s.rk0Root;
        converted++;
      }
      if ((s.stage === "rk1" && !s.gens?.[1]) || (s.stage === "rk0" && typeof s.rootKey !== "string" && !s.gens?.[0])) { delete devs[did]; dropped++; }
    }
  }
  return { converted, dropped, r2Cutover };
}

/* ── packet signing ──
   session:propose / session:ack carry no blob — ekPub is a public key,
   not secret, so nothing here needs encryption; the signature is what
   makes it trustworthy. Mandatory signature, same trust tier as
   app:migrate / app:burn / the call and data signaling groups — this
   drives crypto session state, not just display, so an unsigned or
   invalid packet is dropped outright rather than flagged and shown.
── */
// kemPub (propose) / kemCt (ack), 0.8.0: part of the signed body ONLY when present,
// as the final keys, so a relay can neither strip nor swap them (stripping changes
// the signed bytes) and kem-less packets keep their old signed form.
function x4dhSignedBody(obj) {
  const { type, from, to, sessionEpoch, ekPub, deviceId, ts, kemPub, kemCt } = obj;
  const body = { type, from, to, sessionEpoch, ekPub, deviceId: deviceId || null, ts };
  if (kemPub) body.kemPub = kemPub;
  if (kemCt)  body.kemCt  = kemCt;
  return body;
}
function signX4DHPacket(obj) {
  return signBlob(x4dhSignedBody(obj));
}
function verifyX4DHPacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  return verifyBlob(x4dhSignedBody(obj), obj.sig, contactSignPublicKey);
}

/* ── automatic trigger (X4DH.md §13.3) ──
   Passive discovery, not a poll: this piggybacks on recordKnownDevice()
   rather than scanning contacts on a timer, because §13.3's whole point
   is that the precondition (theirDeviceId's endpointId known) already
   gets satisfied for free by ordinary traffic — there is no dedicated
   discovery packet to wait on, so there's nothing to poll for either.
   Every call to recordKnownDevice() re-checks whether IT just satisfied
   the precondition for a device we haven't bootstrapped with yet.

   Covers self-pairs too (isFixedInitiator's deviceId tiebreak, §13.1) —
   recordKnownDevice() gets called for self the same passive way it does
   for contacts, mainly via the self-sync backup accept/push handlers.

   x4dhProposeInFlight guards a real race, not a theoretical one:
   recordKnownDevice() can fire twice in quick succession for the same
   device (e.g. two messages arriving back to back), and sendX4DHPropose
   doesn't actually WRITE the new session into state.x4dhSessions until
   after its own await (ephemeral generation + HKDF) completes — so two
   back-to-back calls here could both see "no session yet" and both
   fire, generating two different ephemerals toward the same device. The
   guard is populated synchronously the instant this function decides to
   fire, closing the window before either proposal's own async work has
   a chance to run.
── */
const x4dhProposeInFlight = new Set();   // "contactId:theirDeviceId" — see comment above

function maybeTriggerX4DHPropose(contactId, theirDeviceId) {
  if (!theirDeviceId) return;
  // Only real exclusion left: never propose toward our OWN current
  // device. recordKnownDevice(state.publicId, state.deviceId) fires at
  // login (see getOrCreateDeviceSeed's call site), which would
  // otherwise reach every check below — isFixedInitiator's self-
  // tiebreak treats an exact deviceId match as "not lower"
  // (state.deviceId < state.deviceId is false), so this happens to be
  // safe by coincidence already, but it's cheap enough to make
  // explicit rather than lean on that coincidence holding forever.
  if (contactId === state.publicId && theirDeviceId === state.deviceId) return;
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked || !contact.x25519PublicKey) return;
  // Every bail below is mlog.debug — console-only (see mlog's own
  // definition), deliberately not the in-page 20-line ring buffer.
  // This runs on EVERY recordKnownDevice() call, i.e. every message
  // received from every contact — logging these at info level would
  // drown the in-page log in "skipped" lines for the overwhelmingly
  // common case (a session already exists, or we're not the
  // initiator). Check the browser console, not the in-page widget,
  // when tracing why a specific device pair isn't proposing.
  if (!isFixedInitiator(contactId, theirDeviceId)) {
    mlog.debug(`X4DH       trigger skipped — not fixed initiator  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }
  const existingSession = getX4DHSession(contactId, theirDeviceId);
  if (existingSession) {
    mlog.debug(`X4DH       trigger skipped — session already exists (stage=${existingSession.stage})  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }
  const theirEndpoint = state.knownDevices[contactId]?.[theirDeviceId]?.endpointId;
  if (!theirEndpoint) {
    mlog.debug(`X4DH       trigger skipped — no known endpoint yet  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }

  const key = `${contactId}:${theirDeviceId}`;
  if (x4dhProposeInFlight.has(key)) {
    mlog.debug(`X4DH       trigger skipped — already in flight  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }
  x4dhProposeInFlight.add(key);
  mlog.debug(`X4DH       trigger firing  ${pid(contactId, { deviceId: theirDeviceId, endpointId: theirEndpoint })}`);
  sendX4DHPropose(contactId, theirDeviceId).finally(() => x4dhProposeInFlight.delete(key));
}

/* ── stuck-at-RK0 detection (X4DH.md §13.2) ──
   Logging is unconditional (subject only to its own cooldown, below);
   AUTOMATIC RETRY is gated separately, on genuine online-transitions
   only — see maybeAutoRetryX4DH. "Stuck" needs a real signal, not just
   elapsed time — a session sitting at RK0 because the OTHER side has
   simply been offline the whole time is completely normal (that's the
   entire point of the async 2DH bootstrap, X4DH.md §5). The signal used
   here is presence: checkStuckX4DHSessions only ever runs from inside
   markOnline(), i.e. only when id has JUST been confirmed online.
   "Stuck" is then just "online right now, AND still at RK0 well past
   the point the original handshake attempt could still be waiting on
   its own."

   Covers both stuck shapes, distinguished by session.initiator:
     - initiator === true  — we sent session:propose and never got
       session:ack back. This is the ONLY shape maybeAutoRetryX4DH ever
       acts on.
     - initiator === false — we received a propose but didn't know the
       sender's endpointId yet. Re-flagging this here on every
       subsequent online sighting is genuinely useful — nothing else
       ever revisits that decision.

   Threshold is 2× X4DH_PROPOSAL_TIMEOUT_MS, not 1×: at 1× the
   pendingX4DHProposals entry has JUST expired — doubling it gives
   clean separation from that boundary rather than racing it.
── */
const X4DH_STUCK_RK0_THRESHOLD_MS = 2 * X4DH_PROPOSAL_TIMEOUT_MS;   // 120s — see comment above for why 2×, not 1×
const X4DH_STUCK_LOG_COOLDOWN_MS  = 5 * 60 * 1000;                  // don't re-flag the same stuck session more than once per 5 min
const _lastStuckX4DHFlag = new Map();   // "contactId:theirDeviceId" -> last-flagged timestamp

// Retry budget — Roadmap.md's "cap attempts (~10), gated on discrete
// online-transition events, not elapsed time." See maybeAutoRetryX4DH.
const MAX_X4DH_RETRY_ATTEMPTS = 10;

function checkStuckX4DHSessions(id, isTransition = false) {
  const devices = state.x4dhSessions[id];
  if (!devices) return;
  const now = Date.now();
  for (const [deviceId, session] of Object.entries(devices)) {
    if (session.stage !== "rk0") continue;   // already upgraded, or a shape this doesn't need to care about
    const stuckForMs = now - (session.establishedAt || 0);
    if (stuckForMs < X4DH_STUCK_RK0_THRESHOLD_MS) continue;   // still within the original handshake's own window — not suspicious yet

    const key = `${id}:${deviceId}`;
    const lastFlagged = _lastStuckX4DHFlag.get(key);
    if (!lastFlagged || (now - lastFlagged) >= X4DH_STUCK_LOG_COOLDOWN_MS) {
      _lastStuckX4DHFlag.set(key, now);
      const role = session.initiator
        ? "we proposed, never got session:ack back"
        : "we received a propose but never sent our own ack (endpoint unknown at the time)";
      mlog.warn(`X4DH       stuck at RK0  ${pid(id, { deviceId })}  epoch=${pid(session.sessionEpoch)}  stuck_for=${Math.round(stuckForMs/1000)}s  (${role})`);
    }

    // Retry is gated on the transition itself, independent of the log
    // cooldown just above — a peer that's been online the whole time
    // doesn't get repeated retries just because five minutes passed and
    // the log line fired again; a peer that drops and reconnects gets a
    // fresh shot immediately even if we only just logged the stuck state
    // moments before disconnecting.
    if (isTransition) maybeAutoRetryX4DH(id, deviceId, session);
  }
}

/* ── automatic retry, gated on online-transitions (Roadmap.md) ──
   Only ever called from checkStuckX4DHSessions on a genuine false→true
   presence edge for the contact. Responder-side stuck sessions
   (session.initiator === false) are deliberately left untouched — there
   is nothing THIS device can do about that shape; the fix is the OTHER
   side re-proposing, not something we can drive from here.

   Budget accounting: retryAttempts counts REAL fired retries (a
   successful call into retryX4DHPropose), not attempts blocked by
   retryX4DHPropose's own internal refusal (no session / wrong stage /
   not the fixed initiator) — a refusal there means nothing was actually
   sent, so it doesn't cost anything from this budget. Boundary: attempts
   0 through MAX_X4DH_RETRY_ATTEMPTS-1 (10 total) each fire a real retry
   and bump the counter to match; the check that runs AFTER the 10th
   successful retry (i.e. attempts already at 10) is what flips to
   exhausted — the 10th attempt itself is not suppressed.

   Re-arm rule: a transition arriving while retryExhaustedAt is set is
   itself the re-arm event — it clears exhaustion and immediately spends
   the first attempt of the new budget in this same call.
── */
async function maybeAutoRetryX4DH(contactId, theirDeviceId, session) {
  if (!session.initiator) return;

  if (session.retryExhaustedAt) {
    mlog.info(`X4DH       auto-retry re-armed by online-transition  ${pid(contactId, { deviceId: theirDeviceId })} — budget reset`);
    session.retryAttempts    = 0;
    session.retryExhaustedAt = null;
  }

  const attempts = session.retryAttempts || 0;
  if (attempts >= MAX_X4DH_RETRY_ATTEMPTS) {
    if (!session.retryExhaustedAt) {
      session.retryExhaustedAt = Date.now();
      await saveX4DHSessions();
      mlog.warn(`X4DH       stuck at RK0, retries exhausted (${attempts}x)  ${pid(contactId, { deviceId: theirDeviceId })} — will retry again after this peer's next reconnect`);
    }
    return;
  }

  mlog.info(`X4DH       auto-retry firing (attempt ${attempts + 1}/${MAX_X4DH_RETRY_ATTEMPTS})  ${pid(contactId, { deviceId: theirDeviceId })}`);
  const ok = await retryX4DHPropose(contactId, theirDeviceId);
  if (!ok) return;   // retryX4DHPropose already logs its own refusal reason — no budget spent

  // retryX4DHPropose → sendX4DHPropose → storeX4DHSessionRK0 has already
  // replaced the session object by this point (preserving retryAttempts/
  // retryExhaustedAt per storeX4DHSessionRK0's own carry-forward) — bump
  // the counter on the FRESH object via a fresh lookup, not the stale
  // `session` reference this function was called with.
  const updated = getX4DHSession(contactId, theirDeviceId);
  if (updated) {
    updated.retryAttempts = attempts + 1;
    updated.lastRetryAt   = Date.now();
    await saveX4DHSessions();
  }
}

/* ── x4dhDebug — console-only, not wired into any UI or automatic path.
   Exists purely to let retry-budget logic (and, later, the epoch-guard
   replay test flagged in Roadmap.md) be exercised without waiting on
   real handshake timing. ── */
window.x4dhDebug = {
  // console.table dump across every contact/device this identity has an
  // X4DH session with — stage, age, initiator role, retry bookkeeping.
  list() {
    const rows = [];
    for (const [contactId, devices] of Object.entries(state.x4dhSessions)) {
      for (const [deviceId, s] of Object.entries(devices)) {
        rows.push({
          contact: pid(contactId), device: pid(deviceId),
          stage: s.stage, initiator: s.initiator,
          ageSec: Math.round((Date.now() - (s.establishedAt || 0)) / 1000),
          retryAttempts: s.retryAttempts || 0,
          exhausted: !!s.retryExhaustedAt,
          deferredAck: !!s.pendingAck,
          sendStage: s.sendStage || s.stage, rk0Kept: !!s.gens?.[0], chain: JSON.stringify(x4dhChainInfo(contactId, deviceId)),
          epoch: pid(s.sessionEpoch),
        });
      }
    }
    console.table(rows);
    return rows;
  },
  // Thin wrapper over the existing manual helper — uncapped, unaffected
  // by the retry budget above (that budget only gates the AUTOMATIC
  // caller, maybeAutoRetryX4DH).
  retry(contactId, theirDeviceId) {
    return retryX4DHPropose(contactId, theirDeviceId);
  },
  // Manufactures a session sitting at RK0, stuck_for comfortably past
  // X4DH_STUCK_RK0_THRESHOLD_MS, with a chosen starting retryAttempts/
  // exhausted state. Deliberately does NOT fake
  // state.knownDevices[contactId][theirDeviceId].endpointId or override
  // isFixedInitiator's real comparison — both are read live from actual
  // identity material by sendX4DHPropose/retryX4DHPropose. Run
  // x4dhDebug.check() against the SAME pair first to confirm both
  // preconditions actually hold before expecting a retry to fire.
  forceStuck(contactId, theirDeviceId, { retryAttempts = 0, exhausted = false } = {}) {
    if (!state.x4dhSessions[contactId]) state.x4dhSessions[contactId] = {};
    state.x4dhSessions[contactId][theirDeviceId] = {
      sessionEpoch: crypto.randomUUID(), stage: "rk0",
      rootKey: rawToBase64(crypto.getRandomValues(new Uint8Array(32))),
      initiator: true,
      establishedAt: Date.now() - (X4DH_STUCK_RK0_THRESHOLD_MS + 5000),
      upgradedAt: null, proposeTs: Date.now() - (X4DH_STUCK_RK0_THRESHOLD_MS + 5000),
      retryAttempts, retryExhaustedAt: exhausted ? Date.now() : null,
      lastRetryAt: null,
    };
    saveX4DHSessions();
    mlog.info(`X4DH       forceStuck  ${pid(contactId, { deviceId: theirDeviceId })}  retryAttempts=${retryAttempts}  exhausted=${exhausted}`);
  },
  // Drives checkStuckX4DHSessions directly with isTransition=true,
  // without needing a real presence signal to arrive first.
  simulateTransition(contactId) {
    checkStuckX4DHSessions(contactId, true);
  },
  // Diagnostic: surfaces the actual live preconditions retryX4DHPropose/
  // sendX4DHPropose will check, in one call.
  check(contactId, theirDeviceId) {
    const result = {
      isFixedInitiator: isFixedInitiator(contactId, theirDeviceId),
      endpointKnown: state.knownDevices[contactId]?.[theirDeviceId]?.endpointId || null,
      session: getX4DHSession(contactId, theirDeviceId),
    };
    console.table([result]);
    return result;
  },
};

/* ── send side ──
   sendX4DHPropose(contactId, theirDeviceId) — X4DH.md §3/§4. Only ever
   valid to call when isFixedInitiator(contactId, theirDeviceId) is true;
   the automatic trigger (maybeTriggerX4DHPropose, above) is responsible
   for that decision, but this function re-checks and refuses rather
   than trusting every future call site to get it right.

   Requires theirDeviceId's endpointId already on file (§13.3's
   precondition — learned passively the same way ordinary message
   fanout already learns it). If it isn't known yet, there's no compound
   address to propose to, and this bails rather than guessing at a
   broadcast form session:propose deliberately has no meaning for (see
   server.py — a bare `to` is rejected outright for this type).
── */
async function sendX4DHPropose(contactId, theirDeviceId) {
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked || !contact.x25519PublicKey) return false;
  if (!isFixedInitiator(contactId, theirDeviceId)) {
    mlog.warn(`X4DH       refusing to propose — not the fixed initiator  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  const theirEndpoint = state.knownDevices[contactId]?.[theirDeviceId]?.endpointId;
  if (!theirEndpoint) {
    mlog.debug(`X4DH       propose deferred — no known endpoint yet  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }

  const { priv: ekPriv, pub: ekPub } = generateX25519Ephemeral();
  // ML-KEM-768 keypair for this proposal (0.8.0). The secret key lives only in the
  // pending entry (memory, 60 s), never in the session record or storage.
  let kem;
  try { kem = kemKeygen(); }
  catch (e) { mlog.err(`X4DH       propose NOT sent — ML-KEM keygen failed: ${e.message}`); return false; }
  const dh1 = x25519.getSharedSecret(state.x25519Seed, contact.x25519PublicKey);
  const dh2 = x25519.getSharedSecret(ekPriv, contact.x25519PublicKey);
  const rk0 = await deriveX4DHRootStage1(dh1, dh2);

  const sessionEpoch = crypto.randomUUID();
  const proposeTs    = Date.now();   // one value, used for both storage and the outgoing packet's signed `ts` — see storeX4DHSessionRK0's own comment
  const pendingKey   = pendingX4DHKey(contactId, theirDeviceId, sessionEpoch);
  pendingX4DHProposals.set(pendingKey, {
    ekPriv, kemSk: kem.sk, kemPub: kem.pub, createdAt: Date.now(), timeoutHandle: schedulePendingX4DHExpiry(pendingKey),
  });
  // Rule 1: the propose goes out only once the RK0 it creates is on disk. If the
  // write fails nothing is sent and the pending ephemeral is dropped; the session
  // is in memory at rk0/initiator and the stuck-retry re-proposes later.
  if (!(await storeX4DHSessionRK0(contactId, theirDeviceId, sessionEpoch, rk0, true, proposeTs))) {
    clearTimeout(pendingX4DHProposals.get(pendingKey)?.timeoutHandle);
    kem.sk.fill(0);
    pendingX4DHProposals.delete(pendingKey);
    mlog.err(`X4DH       propose NOT sent — session state could not be saved  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(sessionEpoch)}`);
    return false;
  }

  const obj = {
    type: "session:propose", from: state.publicId, to: buildAddress(contactId, theirEndpoint),
    sessionEpoch, ekPub: b64e(ekPub), kemPub: b64e(kem.pub), deviceId: state.deviceId, ts: proposeTs,
  };
  obj.sig = signX4DHPacket(obj);
  const viaRelay = sendToRelay(contactId, obj, true);
  if (!viaRelay) sendSignal(obj);
  mlog.info(`→ X4DH_PROPOSE to   ${pid(contactId, { deviceId: theirDeviceId, endpointId: theirEndpoint })}  epoch=${pid(sessionEpoch)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
  return true;
}

/* ── receive side ──
   handleX4DHPropose(msg) — X4DH.md §6/§7. Always replies immediately.
   Per §6.1/§7.1, the receiving side computes RK0 too before folding in
   DH3/DH4 — cheap (two ECDH calls with material already in hand), not
   skippable under the incremental construction this project settled on.

   Reprocessing the SAME propose twice is a real, confirmed-live-on-
   meshdev desync risk, not a theoretical one: session:propose is
   durably buffered even when live delivery succeeds (same class as
   app:migrate/app:burn), so a brief reconnect shortly after can re-flush
   an already-handled propose. Guarded here the same way the backup/
   restore handshake family already guards against its own near-
   simultaneous redelivery: isDuplicateInbound/DEDUP_WINDOW_MS.
── */
async function handleX4DHPropose(msg) {
  if (!msg.from || !msg.to || !msg.sessionEpoch || !msg.ekPub || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked || !contact.x25519PublicKey) return;
  if (isDuplicateInbound(`x4dh_propose:${msg.from}:${msg.deviceId}:${msg.sessionEpoch}`)) {
    mlog.debug(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: msg.deviceId })} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }
  if (!verifyX4DHPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← X4DH_PROPOSE from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  const theirDeviceId = msg.deviceId;
  // §13.1 — a propose from a sender who should never have been the
  // initiator toward us is either a bug or something probing the
  // structural glare-elimination rule. Reject rather than silently
  // playing along.
  if (theirDeviceId && isFixedInitiator(msg.from, theirDeviceId)) {
    mlog.warn(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — sender is not the fixed initiator for this pair, dropped`);
    return;
  }
  markOnline(msg.from);

  // X4DH.md §13.2 — refuse a propose that isn't STRICTLY newer than
  // whatever we already adopted for this device.
  // ts is inside the signed body; a propose without a usable one cannot be
  // ordered against anything (and `undefined <= n` is false, which would
  // wave it straight past the guard below), so it is refused.
  if (!Number.isFinite(msg.ts) || msg.ts <= 0) {
    mlog.warn(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — missing/invalid ts, dropped`);
    return;
  }
  const existingSession = getX4DHSession(msg.from, theirDeviceId);
  const existingMark    = existingSession ? sessionProposeMark(existingSession) : null;
  if (existingMark != null && msg.ts <= existingMark) {
    mlog.warn(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — stale (ts=${msg.ts} <= existing proposeTs=${existingMark}), refusing to regress session (stage=${existingSession.stage}), dropped`);
    return;
  }
  if (msg.ts > Date.now() + X4DH_PROPOSE_TS_SKEW_MS) {
    mlog.warn(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — ts is ${Math.round((msg.ts - Date.now()) / 60000)} min ahead of our clock, accepted; recorded as now+${X4DH_PROPOSE_TS_SKEW_MS / 60000}min`);
  }

  const ekAPub = tryBytes(msg.ekPub, 32);
  if (!ekAPub) {
    mlog.warn(`\u2190 X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 ekPub malformed, dropped`);
    return;
  }
  // kemPub is required: every session is hybrid (ML-KEM-768 + X25519). A propose
  // without one comes from a client that predates the hybrid handshake and is refused;
  // so is one whose key is not a valid ML-KEM-768 public key — checked by a trial
  // encapsulation (noble verifies the modulus) BEFORE anything is stored.
  if (msg.kemPub == null) {
    mlog.warn(`\u2190 X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 no kemPub (classical propose, not supported any more), dropped`);
    return;
  }
  const kemAPub = tryBytes(msg.kemPub, KEM_PK_LEN);
  try { if (!kemAPub) throw new Error("bad length"); kemEncap(kemAPub); }
  catch (e) {
    mlog.warn(`\u2190 X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 kemPub invalid (${e.message}), dropped`);
    return;
  }
  const dh1 = x25519.getSharedSecret(state.x25519Seed, contact.x25519PublicKey);
  const dh2 = x25519.getSharedSecret(state.x25519Seed, ekAPub);
  const rk0 = await deriveX4DHRootStage1(dh1, dh2);
  if (!(await storeX4DHSessionRK0(msg.from, theirDeviceId, msg.sessionEpoch, rk0, false, msg.ts))) {
    mlog.err(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — RK0 could not be saved, not acking (the initiator's stuck-retry will propose again)`);
    return;
  }

  const theirEndpoint = state.knownDevices[msg.from]?.[theirDeviceId]?.endpointId;
  if (!theirEndpoint) {
    // NOT a "can't happen" — it is the ordinary first-contact race. The
    // initiator proposes the moment it learns OUR endpoint (from our first
    // message to it); the only thing that would tell US its endpoint is its
    // delivery ack, which follows that propose, so the propose can win the
    // race to the relay. §13.3's "already known by now" only holds when the
    // initiator happened to message us first. We can't address a
    // session:ack without a compound `to`, so instead of giving up (the old
    // behaviour left BOTH sides at RK0 until the stuck-retry fired, minutes
    // later) the verified propose is parked on the RK0 session as
    // `pendingAck`, and recordKnownDevice -> maybeCompleteDeferredAck
    // finishes the handshake the moment the endpoint is learned. Everything
    // needed to finish is already on the session (rootKey = RK0) plus the
    // initiator's ephemeral PUBLIC key stored here, so nothing secret is
    // added to what is persisted. Only honoured for X4DH_DEFERRED_ACK_WINDOW_MS.
    // The check above and this set happen in ONE synchronous stretch (no await
    // between them), so an endpoint learned by another handler can't slip
    // into the gap — it either shows up in the lookup above or finds
    // pendingAck already set.
    const session = getX4DHSession(msg.from, theirDeviceId);
    if (session && session.sessionEpoch === msg.sessionEpoch) {
      session.pendingAck = { ekPub: rawToBase64(ekAPub), kemPub: rawToBase64(kemAPub), receivedAt: Date.now() };
      await saveX4DHSessions();
      mlog.info(`← X4DH_PROPOSE from ${pid(msg.from, { deviceId: theirDeviceId })} — endpoint not known yet, ack deferred (up to ${X4DH_DEFERRED_ACK_WINDOW_MS / 1000}s) — session stays at RK0 meanwhile`);
    }
    return;
  }
  await completeX4DHAck(msg.from, theirDeviceId, theirEndpoint, msg.sessionEpoch, ekAPub, rk0, kemAPub);
}

/* ── deferred ack (the first-contact race) ──
   completeX4DHAck is the responder's whole second half — DH3/DH4, upgrade
   to RK1, send session:ack — pulled out of handleX4DHPropose so the direct
   path (endpoint already known) and the deferred path (endpoint learned
   later, maybeCompleteDeferredAck) are the SAME code.

   Upgrades only if the session is STILL the one this propose created
   (upgradeX4DHSessionToRK1's epoch match). If a newer propose replaced it
   during the awaits above, nothing is acked: acking a superseded epoch
   would leave the initiator holding an RK1 we no longer have. (The old
   inline code ignored upgrade's return value and acked regardless.)

   WINDOW. The initiator discards its ephemeral private key after
   X4DH_PROPOSAL_TIMEOUT_MS (60s) and we move to RK1 BEFORE the ack is
   delivered, so a late ack would leave us at RK1 and it at RK0 — each side
   unable to decrypt the other. A deferred ack is therefore only completed
   within X4DH_DEFERRED_ACK_WINDOW_MS (30s) of receiving the propose — half
   the initiator's lifetime, leaving room for transit. Past that we stay at
   RK0 and the existing stuck-retry repairs it, exactly as before this
   change. The real race closes in milliseconds, so the window is only a
   backstop. Must stay well below X4DH_PROPOSAL_TIMEOUT_MS. */
const X4DH_DEFERRED_ACK_WINDOW_MS = 30_000;
const x4dhAckInFlight = new Set();   // "contactId:theirDeviceId" — one completion at a time per device

async function completeX4DHAck(contactId, theirDeviceId, theirEndpoint, sessionEpoch, ekAPub, rk0, kemAPub) {
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked || !contact.x25519PublicKey) return false;

  const { priv: ekBPriv, pub: ekBPub } = generateX25519Ephemeral();
  const dh3 = x25519.getSharedSecret(ekBPriv, contact.x25519PublicKey);
  const dh4 = x25519.getSharedSecret(ekBPriv, ekAPub);
  let kemEnc;   // { ss, ct }
  try { kemEnc = kemEncap(kemAPub); }
  catch (e) { mlog.warn(`X4DH       ML-KEM encapsulation failed (${e.message}) — not acking  ${pid(contactId, { deviceId: theirDeviceId })}`); return false; }
  const rk1 = await deriveX4DHRootStage2(rk0, dh3, dh4, { ss: kemEnc.ss, pub: kemAPub, ct: kemEnc.ct });
  kemEnc.ss.fill(0);
  const upgradedOk = await upgradeX4DHSessionToRK1(contactId, theirDeviceId, sessionEpoch, rk1, "rk0", { ourPriv: ekBPriv, ourPub: ekBPub });
  ekBPriv.fill(0);   // the session holds its own copy now (it is our first ratchet key until the initiator's first chain arrives)
  if (!upgradedOk) return false;

  const ackObj = {
    type: "session:ack", from: state.publicId, to: buildAddress(contactId, theirEndpoint),
    sessionEpoch, ekPub: b64e(ekBPub), kemCt: b64e(kemEnc.ct), deviceId: state.deviceId, ts: Date.now(),
  };
  ackObj.sig = signX4DHPacket(ackObj);
  const viaRelay = sendToRelay(contactId, ackObj, true);
  if (!viaRelay) sendSignal(ackObj);
  mlog.info(`→ X4DH_ACK     to   ${pid(contactId, { deviceId: theirDeviceId, endpointId: theirEndpoint })}  epoch=${pid(sessionEpoch)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
  return true;
}

// Called from recordKnownDevice on EVERY observation of a device — so a
// no-op the overwhelming majority of the time (no pendingAck). Fires when
// the endpoint that was missing at propose time has now been learned.
async function maybeCompleteDeferredAck(contactId, theirDeviceId) {
  if (!theirDeviceId) return;
  const session = getX4DHSession(contactId, theirDeviceId);
  const pending = session?.pendingAck;
  if (!pending) return;
  const key = `${contactId}:${theirDeviceId}`;
  if (x4dhAckInFlight.has(key)) return;
  const theirEndpoint = state.knownDevices[contactId]?.[theirDeviceId]?.endpointId;
  if (!theirEndpoint) return;   // still unknown — keep waiting

  const ageMs = Date.now() - pending.receivedAt;
  if (session.stage !== "rk0" || session.initiator || ageMs > X4DH_DEFERRED_ACK_WINDOW_MS || !pending.kemPub) {   // no kemPub = parked by a build that still allowed classical: not completable
    delete session.pendingAck;
    await saveX4DHSessions();
    mlog.info(ageMs > X4DH_DEFERRED_ACK_WINDOW_MS
      ? `X4DH       deferred ack window expired (${Math.round(ageMs / 1000)}s > ${X4DH_DEFERRED_ACK_WINDOW_MS / 1000}s) — staying at RK0 until the initiator retries  ${pid(contactId, { deviceId: theirDeviceId })}`
      : `X4DH       deferred ack dropped — session no longer a pending responder RK0  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return;
  }

  x4dhAckInFlight.add(key);
  const epoch = session.sessionEpoch;
  (async () => {
    try {
      const ekAPub  = base64ToRaw(pending.ekPub);
      const kemAPub = base64ToRaw(pending.kemPub);
      const rk0    = base64ToRaw(session.rootKey);   // stage is rk0 (checked above), so this IS RK0
      mlog.info(`X4DH       endpoint learned — completing deferred ack  ${pid(contactId, { deviceId: theirDeviceId, endpointId: theirEndpoint })}  epoch=${pid(epoch)}  after=${Math.round(ageMs)}ms`);
      await completeX4DHAck(contactId, theirDeviceId, theirEndpoint, epoch, ekAPub, rk0, kemAPub);
    } catch(e) {
      mlog.warn(`X4DH       deferred ack failed: ${e.message}  ${pid(contactId, { deviceId: theirDeviceId })}`);
    } finally {
      x4dhAckInFlight.delete(key);
      // a newer propose may have parked ITS pendingAck while we were busy
      const s = getX4DHSession(contactId, theirDeviceId);
      if (s?.pendingAck && s.sessionEpoch !== epoch) maybeCompleteDeferredAck(contactId, theirDeviceId).catch(e => mlog.warn(`X4DH       deferred ack failed: ${e.message}`));
    }
  })();
}

// handleX4DHAck(msg) — X4DH.md §6/§7.1. Looks up the pending proposal
// this ack answers; a miss means stale/duplicate/already-upgraded/
// timed-out and is dropped rather than guessed at.
async function handleX4DHAck(msg) {
  if (!msg.from || !msg.to || !msg.sessionEpoch || !msg.ekPub || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked || !contact.x25519PublicKey) return;
  if (!verifyX4DHPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← X4DH_ACK     from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  markOnline(msg.from);

  const theirDeviceId = msg.deviceId;
  const key     = pendingX4DHKey(msg.from, theirDeviceId, msg.sessionEpoch);
  const pending = pendingX4DHProposals.get(key);
  if (!pending) {
    mlog.debug(`← X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} — no matching pending proposal, dropped`);
    return;
  }

  const session = getX4DHSession(msg.from, theirDeviceId);
  if (!session || session.sessionEpoch !== msg.sessionEpoch || session.stage !== "rk0" || typeof session.rootKey !== "string") {   // an ack only ever upgrades an rk0 session — which is the one that still has its root
    mlog.warn(`← X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} — no matching rk0 session on file, dropped`);
    clearTimeout(pending.timeoutHandle);
    if (pending.kemSk) pending.kemSk.fill(0);
    pendingX4DHProposals.delete(key);
    return;
  }

  const ekBPub = tryBytes(msg.ekPub, 32);
  if (!ekBPub) {
    mlog.warn(`\u2190 X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 ekPub malformed, dropped`);
    return;
  }
  // kemCt is required (every session is hybrid). The ack's signature is already verified
  // above — that must stay true before decapsulating: decapsulation implicit-rejects, so a
  // forged ct would not throw, it would silently derive a different key. An ack without one
  // is a classical responder: dropped, the pending proposal is left to expire on its own.
  if (msg.kemCt == null) {
    mlog.warn(`\u2190 X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 no kemCt (classical ack, not supported any more), dropped`);
    return;
  }
  const kemCt = tryBytes(msg.kemCt, KEM_CT_LEN);
  if (!kemCt || !pending.kemSk) {
    mlog.warn(`\u2190 X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 kemCt malformed or no kem state, dropped`);
    return;
  }
  let kemSS;
  try { kemSS = kemDecap(kemCt, pending.kemSk); }
  catch (e) {
    mlog.warn(`\u2190 X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })} \u2014 ML-KEM decapsulation failed (${e.message}), dropped`);
    return;
  }
  const dh3    = x25519.getSharedSecret(state.x25519Seed, ekBPub);
  const dh4    = x25519.getSharedSecret(pending.ekPriv, ekBPub);
  const rk0    = base64ToRaw(session.rootKey);
  const kemPubSent = pending.kemPub;   // our own public key, kept for the transcript hash
  const rk1    = await deriveX4DHRootStage2(rk0, dh3, dh4, { ss: kemSS, pub: kemPubSent, ct: kemCt });
  const upgraded = await upgradeX4DHSessionToRK1(msg.from, theirDeviceId, msg.sessionEpoch, rk1, "rk1", { theirPub: ekBPub });

  // Ephemeral private keys' job is done — discard them now rather than
  // waiting for their scheduled expiry. (Also when the upgrade could not be
  // SAVED: the session is at RK1 in memory, a retry is a new propose with a new
  // ephemeral, and this one must not be replayable.)
  kemSS.fill(0);
  if (pending.kemSk) pending.kemSk.fill(0);
  clearTimeout(pending.timeoutHandle);
  pendingX4DHProposals.delete(key);
  mlog.info(upgraded
    ? `← X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })}  epoch=${pid(msg.sessionEpoch)} — session upgraded to RK1`
    : `← X4DH_ACK     from ${pid(msg.from, { deviceId: theirDeviceId })}  epoch=${pid(msg.sessionEpoch)} — NOT upgraded (stale, or the upgrade could not be saved — see above)`);
}

// retryX4DHPropose(contactId, theirDeviceId) — Roadmap.md's "session
// bootstrap and session reset are the same mechanism" framing: this is
// just sendX4DHPropose called a second time, with a guard in front
// refusing anything that isn't a genuinely stuck initiator-side RK0
// session. Uncapped and manual — the retry BUDGET (MAX_X4DH_RETRY_
// ATTEMPTS) lives entirely in maybeAutoRetryX4DH, the automatic caller;
// this function itself has no memory of how many times it's been
// called and never refuses on that basis.
async function retryX4DHPropose(contactId, theirDeviceId) {
  const session = getX4DHSession(contactId, theirDeviceId);
  if (!session) {
    mlog.warn(`X4DH       retry refused — no session on file  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  if (session.stage !== "rk0") {
    mlog.warn(`X4DH       retry refused — session not at rk0 (stage=${session.stage})  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  if (!isFixedInitiator(contactId, theirDeviceId)) {
    mlog.warn(`X4DH       retry refused — not the fixed initiator  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  mlog.info(`X4DH       retrying propose  ${pid(contactId, { deviceId: theirDeviceId })}  (was stuck at epoch=${pid(session.sessionEpoch)})`);
  return sendX4DHPropose(contactId, theirDeviceId);
}

/* ══════════════════════════════════════════
   PER-DEVICE FANOUT — SESSION-ONLY (6.0.0)
   Every app:message that carries CONTENT (text, audio, image, reaction,
   call notice, selfsync) goes out under X4DH session keys and under
   nothing else. The static-static identity key (contact.encKey) encrypts no
   content any more: it is deterministic from the two identity keys, so
   anything riding it is readable by whoever later obtains either identity
   key. It still carries exactly one thing — the content-free HELLO further
   down — because a first contact has no session yet and something has to
   carry the device/endpoint discovery that session bootstrap needs.

   resolveDeviceTargets still decides WHO is addressed. This function
   decides whether each target can be addressed SECURELY:
     - a targeted device with a send-ready session (isSessionSendReady) gets
       its OWN ciphertext under its own wire key, addressed directly;
     - a targeted device without one is skipped and counted in
       awaitingSession — it is never handed a legacy-key copy;
     - the bare-addressed identity broadcast no longer exists (it could only
       ever be legacy-keyed).
   When some fresh device still has no session (contactNeedsHello), a
   rate-limited hello goes out as well — that is what gets the missing
   session built. What becomes of the MESSAGE when nobody is ready is the
   caller's decision: sendContent holds it and the UI shows "waiting for
   secure session". This function just sends to whoever is ready and
   reports the rest.

   blob/sig legitimately differ per destination (each copy has its own
   key) — that is the point of per-device keys, not an accident. The
   returned `envelopes` is kept only so a caller can hand one to
   packetCache for the ⓘ inspector: the payload is identical across every
   copy, so one representative envelope shows the wire shape.
══════════════════════════════════════════ */

// A session is SEND-READY when we may encrypt content under it.
//   - rk1: ready — the ack has been processed (initiator) or sent (responder).
//   - responder at rk0: ready at once. We only hold a session because the
//     initiator's propose reached us, so the initiator certainly holds RK0;
//     sendStage "rk0" keeps us on that root until it proves RK1.
//   - initiator at rk0: NOT ready inside the handshake window
//     (X4DH_PROPOSAL_TIMEOUT_MS, the life of its ephemeral). A message sent
//     right after the propose can overtake it — the peer's handler stores the
//     session only after an await, and an offline peer's buffer is flushed in
//     no order we control — and with no legacy copy any more, a message the
//     peer cannot decrypt is a LOST message, not a slow one. Once the window
//     has closed the ack can no longer arrive; an RK0 session is then what the
//     stuck-retry logic has always sent under, so it counts as ready.
function isSessionSendReady(contactId, theirDeviceId) {
  const s = getX4DHSession(contactId, theirDeviceId);
  if (!s) return false;
  if (s.stage === "rk1") return true;
  if (!s.initiator) return true;
  return (Date.now() - (s.establishedAt || 0)) > X4DH_PROPOSAL_TIMEOUT_MS;
}

// How many of the contact's TARGETED devices can be sent to right now.
function readyTargetCount(contactId) {
  return resolveDeviceTargets(contactId).targeted.filter(t => isSessionSendReady(contactId, t.deviceId)).length;
}

// Does this contact have a device we hold NO session with at all? Devices
// stale beyond FANOUT_STALE_MS don't count — a dead device must not keep the
// hello firing on every send until the registry prunes it (30 days). A device
// whose handshake is merely in progress has a session record, so it doesn't
// count either. Nothing known at all (a fresh contact) does count.
function contactNeedsHello(contactId) {
  const entries = Object.entries(state.knownDevices[contactId] || {})
    .filter(([deviceId]) => !(contactId === state.publicId && deviceId === state.deviceId));
  if (entries.length === 0) return true;
  const now = Date.now();
  return entries.some(([deviceId, info]) =>
    (now - (info.lastSeen || 0)) <= FANOUT_STALE_MS && !getX4DHSession(contactId, deviceId));
}

/* Largest app:message frame the relay accepts: FRAME_CAP_MESSAGE, which
   server.py clamps to WS_MAX_SIZE (default 2 MiB). A relay can be configured
   lower or higher; this is the default every stock relay ships with. A frame
   over the cap is not answered with an error — the relay closes the whole
   connection (1009 / policy) — and the sender would still have shown "sent".
   So the check lives here, before anything is written to a socket. */
const RELAY_FRAME_CAP_MESSAGE = 2 * 1024 * 1024;

// R1 (0.8.0): each targeted copy is sealed under a ONE-TIME chain key (takeSendKey) and
// carries its header { g, i, t } in the blob. All targets are taken first, then ONE awaited
// saveX4DHSessions records the spent positions, and only then does anything go out
// (rule 1 — see takeSendKey). A copy dropped for size has still spent its position: the
// receiver sees a gap and keeps the skipped key, nothing worse.
async function sendFannedX4DH(contactId, payload) {
  const resolved = resolveDeviceTargets(contactId);
  let sent = false, x4dhCount = 0, awaitingSession = 0, tooBig = 0;
  const envelopes = [];

  const durable = resolved.targeted.length === 0 || await x4dhSessionsDurable();
  if (!durable) logSessionsNotDurable();
  const prepared = [];
  for (const { deviceId, endpointId } of resolved.targeted) {
    const taken = (durable && isSessionSendReady(contactId, deviceId)) ? await takeSendKey(contactId, deviceId) : null;
    if (!taken) { awaitingSession++; continue; }
    const obj = await sealChainEnvelope("app:message", state.publicId, buildAddress(contactId, endpointId), taken.mk, taken.hdr, payload);
    const frameLen = JSON.stringify(obj).length;   // ASCII only: base64url + ids, so chars == bytes
    if (frameLen > RELAY_FRAME_CAP_MESSAGE) {
      tooBig++;
      mlog.warn(`→ MSG too large  to ${pid(contactId, { deviceId })}  ${(frameLen / 1024).toFixed(0)} KiB on the wire, relay limit ${RELAY_FRAME_CAP_MESSAGE / 1024} KiB — not sent`);
      continue;
    }
    prepared.push(obj);
  }
  // rule 1: the spent positions are on disk before any packet that depends on them is on the wire
  if (prepared.length && !(await saveX4DHSessions())) {
    awaitingSession += prepared.length;
    prepared.length = 0;
    logSessionsNotDurable();
  }
  for (const obj of prepared) {
    const viaRelay = sendToRelay(contactId, obj, true);
    if (!viaRelay) sendSignal(obj);
    sent = sent || viaRelay || state.ws?.readyState === WebSocket.OPEN;
    x4dhCount++;
    envelopes.push(obj);
  }

  // Self fanout never says hello: sibling sessions bootstrap through the
  // self-backup handshake and ordinary self traffic (see sendSelfSync).
  const helloWanted = contactId !== state.publicId && contactNeedsHello(contactId);
  if (helloWanted) sendHello(contactId, "fanout");

  return { sent, targetedCount: resolved.targeted.length, x4dhCount, awaitingSession, tooBig, helloWanted, envelopes };
}

// One log fragment for every send path: "2 targeted (1 x4dh, 1 awaiting session) + hello".
function fanSummary(f) {
  const nowhere = (!f.sent && f.x4dhCount > 0) ? " — nowhere, no open socket" : "";
  return `${f.targetedCount} targeted (${f.x4dhCount} x4dh${f.awaitingSession ? `, ${f.awaitingSession} awaiting session` : ""}${f.tooBig ? `, ${f.tooBig} TOO LARGE — not sent` : ""})${f.helloWanted ? " + hello" : ""}${nowhere}`;
}

/* ══════════════════════════════════════════
   HELLO (6.0.0)
   A content-free app:message — { id, type:"hello", ts, deviceId, endpointId,
   relay?, sessions? } — sealed under the legacy static-static key, bare-addressed
   (every device of the contact), signed like any app:message. It is the ONLY
   thing that key still carries, and it holds nothing worth protecting beyond
   what the relay already sees: it exists to tell the other side "this device,
   at this endpoint, exists" so the X4DH bootstrap has the two things it
   needs (recordKnownDevice -> maybeTriggerX4DHPropose on the initiator,
   maybeCompleteDeferredAck on the responder).

   Reply rule: a verified hello from a device we hold no session with is
   answered with our own hello (handleHello). This is what makes it work in
   BOTH directions — the fixed initiator (lower publicId) can only propose
   once it knows the responder's endpoint, and the responder can only ack
   once it knows the initiator's, so each side has to introduce itself.
   Loops are impossible: replies stop as soon as a session record exists,
   and sendHello is rate-limited per contact.

   Triggers: sendContent / sendFannedX4DH when some fresh device has no
   session; a contact's online transition (maybeHelloOnTransition); the
   held outbox's slow retry (HELLO_RETRY_MS); and the reply rule above.
   Receivers need the sender as a contact, so a hello to someone who hasn't
   added us back is dropped there — the next trigger retries.

   Relay side effects (reasoned from server.py, not observed): a hello is an
   ordinary app:message to the relay, so (1) an OFFLINE contact gets it
   buffered for 24h and (2) route_or_buffer fires an empty "wake up" web push
   for it, exactly as for a real message. Both are acceptable for the first
   hello to an offline contact (the buffer is how it finds them later), but a
   periodic retry must not keep waking a phone — hence the retry only goes to
   a contact currently believed online.
══════════════════════════════════════════ */
const HELLO_MIN_INTERVAL_MS = 20_000;        // per contact, for event-driven hellos (send, reply, online transition)
const HELLO_RETRY_MS        = 15 * 60_000;   // per contact, the held outbox's periodic nudge — and only to a contact currently believed online (see flushHeldOnce)
const lastHelloSent = new Map();             // contactId -> ts. Memory only: a reload may legitimately re-send one

/* ── HELLO session list (0.6.6) — desync recovery ──
   HELLO carries one more optional field inside its signed payload:
     sessions: [deviceId, ...]   — the contact's devices WE hold an x4dhSessions
                                    record with, at any stage.
   Why: the fixed initiator (lower publicId) holds an rk1 session, the responder
   lost its side (storage cleared, an old backup restored). The responder sends
   a HELLO — it has no session, so contactNeedsHello is true — but before this
   the initiator had nothing to compare it with: it knows the device, holds a
   session, and does nothing. Now the HELLO says which of the initiator's
   devices the sender still holds, and an initiator that is missing re-proposes
   (new sessionEpoch, the ordinary propose path).
   - absent  = an old client: no conclusion. [] = "I hold none of yours".
   - If we hold more sessions with the contact than HELLO_SESSIONS_MAX the field
     is OMITTED, never truncated — a truncated list would read as "missing".
   - No staleness filter: a device we have not heard from for a month that we
     still hold a session with must stay in the list, or it would be re-proposed
     to the moment it came back.
   - Receive side acts only as the fixed initiator, only for its own deviceId,
     only on an rk1 session older than the propose window (a HELLO built just
     before our propose landed must not trigger another), at most once per
     X4DH_REPAIR_MIN_INTERVAL_MS and X4DH_REPAIR_MAX_ATTEMPTS times per pair
     (memory only; reset when the peer lists us again). A responder never acts. */
const HELLO_SESSIONS_MAX = 64;
function helloSessionList(contactId) {
  const ids = Object.keys(state.x4dhSessions?.[contactId] || {}).filter(isIdLike);
  return ids.length <= HELLO_SESSIONS_MAX ? ids : null;
}
// null = field absent or malformed (ignored); otherwise a Set of device IDs.
function parseHelloSessions(x) {
  if (!Array.isArray(x) || x.length > HELLO_SESSIONS_MAX) return null;
  for (const e of x) if (!isIdLike(e)) return null;
  return new Set(x);
}
const X4DH_REPAIR_MIN_INTERVAL_MS = 2 * 60 * 1000;
const X4DH_REPAIR_MAX_ATTEMPTS    = 10;
const x4dhRepairState = new Map();   // "contactId:theirDeviceId" -> { attempts, lastAt }. Memory only

async function maybeRepairFromHello(contactId, theirDeviceId, listed, helloTs) {
  const key = `${contactId}:${theirDeviceId}`;
  if (listed.has(state.deviceId)) { x4dhRepairState.delete(key); return false; }   // peer agrees the session exists
  if (!isFixedInitiator(contactId, theirDeviceId)) return false;                    // the responder never proposes
  // The relay buffers a HELLO for 24 h and the signature does not expire: a stale
  // one, delivered after the session was rebuilt, would say "missing" about a session
  // that now exists. Only a HELLO stamped within the skew window counts. A peer whose
  // clock is further off than that gets no automatic repair (a manual reset still works).
  if (!Number.isFinite(helloTs) || Math.abs(Date.now() - helloTs) > X4DH_PROPOSE_TS_SKEW_MS) {
    mlog.debug(`X4DH       repair skipped — HELLO ts outside the ${X4DH_PROPOSE_TS_SKEW_MS / 60000}-min window  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  const s = getX4DHSession(contactId, theirDeviceId);
  if (!s) return false;                                                             // no session: the ordinary propose trigger owns this
  if (s.stage !== "rk1") return false;                                              // rk0 stalls belong to the stuck-retry
  const now = Date.now();
  const sinceMs = now - Math.max(s.establishedAt || 0, s.upgradedAt || 0);
  if (sinceMs < X4DH_STUCK_RK0_THRESHOLD_MS) {
    mlog.debug(`X4DH       repair skipped — session only ${Math.round(sinceMs / 1000)}s old  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  const rec = x4dhRepairState.get(key) || { attempts: 0, lastAt: 0 };
  if (now - rec.lastAt < X4DH_REPAIR_MIN_INTERVAL_MS) return false;
  if (rec.attempts >= X4DH_REPAIR_MAX_ATTEMPTS) {
    mlog.debug(`X4DH       repair skipped — attempt budget spent  ${pid(contactId, { deviceId: theirDeviceId })}`);
    return false;
  }
  if (x4dhProposeInFlight.has(key)) return false;
  rec.attempts++; rec.lastAt = now; x4dhRepairState.set(key, rec);   // before any await: two HELLOs in one tick must not both pass
  mlog.warn(`X4DH       peer HELLO does not list us — it lost its side of this session; re-proposing (attempt ${rec.attempts}/${X4DH_REPAIR_MAX_ATTEMPTS})  ${pid(contactId, { deviceId: theirDeviceId })}  epoch=${pid(s.sessionEpoch)}`);
  x4dhProposeInFlight.add(key);
  try { return await sendX4DHPropose(contactId, theirDeviceId); }
  finally { x4dhProposeInFlight.delete(key); }
}

async function sendHello(contactId, reason, minIntervalMs = HELLO_MIN_INTERVAL_MS) {
  if (!state.publicId || !contactId || contactId === state.publicId) return false;
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked || !contact.encKey) return false;
  const now = Date.now();
  if (now - (lastHelloSent.get(contactId) || 0) < minIntervalMs) return false;
  lastHelloSent.set(contactId, now);   // before any await: two callers in the same tick must not both pass
  try {
    const me = state.contacts[state.publicId];
    const sessions = helloSessionList(contactId);   // null (too many) = field omitted
    const payload = { id: crypto.randomUUID(), type: "hello", ts: now,
                      deviceId: state.deviceId, endpointId: state.endpointId,
                      ...(me?.lastRelay ? { relay: { wss: me.lastRelay } } : {}),
                      ...(sessions ? { sessions } : {}) };
    const obj = await sealEnvelope("app:message", state.publicId, contactId, contact.encKey, payload);
    const viaRelay = sendToRelay(contactId, obj, true);
    if (!viaRelay) sendSignal(obj);
    mlog.info(`→ HELLO        to   ${pid(contactId)}  (${reason})  via=${viaRelay ? "relay" : "signal(fallback)"}`);
    return true;
  } catch(e) {
    mlog.warn(`→ HELLO        to   ${pid(contactId)} — send failed: ${e.message}`);
    return false;
  }
}

function maybeHelloOnTransition(id) {
  if (!id || id === state.publicId || !state.contacts[id]) return;
  if (contactNeedsHello(id)) sendHello(id, "online");
}

// receive side — called from receiveMessage once decrypt + verify have run
// (recordKnownDevice there is already valid-gated and has stored the sender's
// deviceId/endpointId, which is the whole point of the packet)
async function handleHello(msg, plain, valid, viaX4DH) {
  const fromDisp = valid ? pid(msg.from, { deviceId: plain.deviceId, endpointId: plain.endpointId }) : pid(msg.from);
  if (!valid) { mlog.warn(`← HELLO        from ${fromDisp} — signature invalid, ignored`); return; }
  if (msg.from === state.publicId) { mlog.debug(`← HELLO        from self — ignored (siblings bootstrap through the self-backup handshake)`); return; }
  if (!plain.deviceId || !plain.endpointId) { mlog.warn(`← HELLO        from ${fromDisp} — deviceId/endpointId missing, ignored`); return; }
  mlog.info(`← HELLO        from ${fromDisp}  key:${viaX4DH ? "x4dh" : "legacy"}`);
  // Reply rule — see HELLO above. A session record (even a half-built one)
  // means the bootstrap is already under way and the peer has what it needs.
  if (!getX4DHSession(msg.from, plain.deviceId)) sendHello(msg.from, "reply");
  // Desync recovery (HELLO session list): sender's view of which of our devices it
  // holds. Signature already verified above; a malformed list is simply ignored.
  const listed = parseHelloSessions(plain.sessions);
  if (listed) {
    try { await maybeRepairFromHello(msg.from, plain.deviceId, listed, plain.ts); }
    catch (e) { mlog.warn(`X4DH       repair from HELLO failed: ${e.message}`); }
  }
}

/* ══════════════════════════════════════════
   LIVE (ONE-WAY) QR   [reasoned-not-observed until run live]
   The normal address QR is two-way: each side has to add the other, because
   receiveMessage drops every sender who isn't a contact. A live QR lets ONE
   side show and the other scan:

     shower  arms a token (armQrLive) and shows  <address>~<token>
     scanner adds the shower (addContact) and sends an INTRODUCTION — an
             app:message whose blob is encrypted under
               HKDF(salt = token, ikm = X25519(scanner ephemeral, shower static))
             and carries { ek, intro:1 } beside iv/data. The payload is the
             scanner's own address + deviceId/endpointId.
     shower  (handleQrIntro) decrypts it, checks the scanner's address hashes
             to the packet's `from`, verifies the envelope signature with the
             key from that address, then adds the scanner and sends the usual
             hello, which bootstraps X4DH exactly as for any new contact.

   Why it can't be hijacked (the properties, and what each one stops):
   - The token is never sent. It is only a KDF salt, so the AES-GCM tag check
     is the token check: no token, no decrypt. The relay sees ek + ciphertext.
   - Single use: the first introduction that fully verifies burns it. A relay
     replaying the packet, or a later scan of a photo of the QR, finds nothing
     armed. A fresh arm is a fresh token, so old ciphertexts stay dead.
   - Short-lived: QR_TOKEN_TTL_MS from arming, judged on OUR clock at the time
     the packet is processed (not on anything the sender claims) — a packet the
     relay buffered and delivers late is rejected. Closing the Add Contact
     dialog disarms immediately; the token lives in memory only.
   - Self-certifying identity: the address in the payload must hash to the
     packet's `from`, and the envelope signature must verify under the signing
     key in that address. Nobody can be added AS someone else, and a relay
     can't rewrite `from`, `to` or `type` (AAD + signature, as for any
     app:message).
   - Nothing happens unless armed: a non-contact's packet is dropped before any
     crypto unless a live token exists, and a wrong-token junk packet costs one
     X25519 + one failed GCM tag. It never disarms the QR, so a stranger can't
     kill your QR by spamming it.
   - Claims are serialised (qrLive.claiming): two valid introductions arriving
     together can't both win; the loser is dropped.
   - A failed verification never burns the token (only a full success does).

   What it does NOT stop, by construction: anyone who gets the token itself —
   a photo of the screen, a shoulder-surfer — and reaches us before the
   intended scanner can add THEMSELVES as a contact (one winner, since it is
   single use). The shower sees who was added (placeholder name + short id, and
   a rename field in the dialog); the intended scanner sees no hello come back.
   That is the price of a bearer token with no second step, and why it is
   short-lived and single-use.

   Needs the shower online while the QR is up — the offline two-way QR is
   unchanged for when that isn't possible. The relay needs no change: an
   introduction is an ordinary app:message (buffered if the shower is briefly
   disconnected, but then rejected once the token has expired).
══════════════════════════════════════════ */
const QR_TOKEN_TTL_MS = 120_000;
const qrLive = { gen: 0, tokenBytes: null, tokenB64: null, expiresAt: 0, claiming: false, timer: null };

// Snapshot for the UI. Never exposes the token itself.
function getQrLiveState() { return { armed: !!qrLive.tokenBytes, expiresAt: qrLive.expiresAt }; }

// Arm a fresh token (replacing any live one). Returns { text, expiresAt } — text
// is what the QR / copy box shows — or null when there is nothing to arm for.
function armQrLive() {
  if (!state.publicId || !state.shareableKey) return null;
  disarmQrLive("re-armed", { notify: false });
  qrLive.gen++;
  qrLive.tokenBytes = crypto.getRandomValues(new Uint8Array(QR_TOKEN_BYTES));
  qrLive.tokenB64   = rawToBase64(qrLive.tokenBytes);
  qrLive.expiresAt  = Date.now() + QR_TOKEN_TTL_MS;
  qrLive.claiming   = false;
  qrLive.timer      = setTimeout(() => disarmQrLive("expired"), QR_TOKEN_TTL_MS);
  mlog.info(`QR_LIVE    armed  (valid ${QR_TOKEN_TTL_MS / 1000}s, single use)`);
  return { text: formatOneWayKey(state.shareableKey, qrLive.tokenB64), expiresAt: qrLive.expiresAt };
}

// notify:false for disarms the UI itself asked for (it already knows).
// onQrLiveEnded is defined in meshchat-gui.js.
function disarmQrLive(reason, { notify = true, claimedId = null } = {}) {
  const was = !!qrLive.tokenBytes;
  clearTimeout(qrLive.timer);
  qrLive.timer = null;
  if (qrLive.tokenBytes) qrLive.tokenBytes.fill(0);
  qrLive.tokenBytes = null; qrLive.tokenB64 = null; qrLive.expiresAt = 0; qrLive.claiming = false;
  if (!was) return;
  mlog.info(`QR_LIVE    disarmed (${reason})`);
  if (notify && typeof onQrLiveEnded === "function") onQrLiveEnded(reason, claimedId);
}

// SCANNER side — one entry point for every add. A plain address is just
// addContact; an address carrying a token also sends the introduction.
async function addContactViaQr(name, text) {
  const { key, token } = parseOneWayKey(text);
  if (!key) return { ok: false, error: "that isn't a valid key" };
  if (!await addContact(name, key, true)) return { ok: false, error: "that isn't a valid key" };
  if (!token) return { ok: true, oneWay: false };
  const parsed = parseShareableKey(key);
  const id = parsed && await deriveIdentityPublicId(parsed.x25519PublicKey, parsed.signPublicKey);
  if (!id || id === state.publicId) return { ok: true, oneWay: false };
  return { ok: true, oneWay: true, id, sent: await sendQrIntro(id, token) };
}

async function sendQrIntro(contactId, tokenB64) {
  const contact = state.contacts[contactId];
  if (!contact?.x25519PublicKey) return false;
  try {
    const tokenBytes = base64ToRaw(tokenB64);
    if (tokenBytes.length !== QR_TOKEN_BYTES) return false;
    const payload = { id: crypto.randomUUID(), type: "intro", ts: Date.now(), addr: state.shareableKey,
                      deviceId: state.deviceId, endpointId: state.endpointId };
    const eph     = generateX25519Ephemeral();
    const wrapKey = await deriveIntroWrapKey(x25519.getSharedSecret(eph.priv, contact.x25519PublicKey), tokenBytes);
    const type = "app:message", to = contactId;
    const blob = await encryptMessage(wrapKey, payload, envelopeAad(type, state.publicId, to));
    blob.intro = 1;
    blob.ek    = b64e(eph.pub);                  // inside the signature: the sig covers the whole blob
    const obj = { type, from: state.publicId, to, blob, sig: signEnvelope(type, state.publicId, to, blob) };
    const viaRelay = sendToRelay(contactId, obj, true);
    if (!viaRelay) sendSignal(obj);
    mlog.info(`→ QR_INTRO     to   ${pid(contactId)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
    return true;
  } catch(e) {
    mlog.warn(`→ QR_INTRO     to   ${pid(contactId)} — send failed: ${e.message}`);
    return false;
  }
}

// SHOWER side — called from receiveMessage for a packet from a NON-contact that
// carries blob.intro. Everything below fails closed and silently (no reply to a
// stranger: nothing to reflect, nothing for a prober to learn from).
async function handleQrIntro(msg) {
  const gen = qrLive.gen;
  if (!qrLive.tokenBytes || qrLive.claiming || Date.now() >= qrLive.expiresAt) {
    mlog.debug(`← QR_INTRO     from ${pid(msg.from)} — no live QR, dropped`);
    return;
  }
  const ek = tryBytes(msg.blob.ek, 32);
  if (msg.type !== "app:message" || msg.blob.v !== 2 || !msg.sig || typeof msg.from !== "string" || !ek) {
    mlog.debug(`← QR_INTRO     from ${pid(msg.from)} — malformed, dropped`);
    return;
  }
  const tokenBytes = qrLive.tokenBytes.slice();   // private copy: a disarm mid-await zeroes the original
  let plain;
  try {
    const shared = x25519.getSharedSecret(state.x25519Seed, ek);
    plain = await decryptMessage(msg.blob, await deriveIntroWrapKey(shared, tokenBytes), envelopeAad(msg.type, msg.from, msg.to));
  } catch(e) {
    mlog.debug(`← QR_INTRO     from ${pid(msg.from)} — not decryptable under the live token, ignored`);
    return;
  } finally { tokenBytes.fill(0); }

  // The token is proven. Re-check the world after the awaits, then take the claim.
  if (gen !== qrLive.gen || !qrLive.tokenBytes || qrLive.claiming || Date.now() >= qrLive.expiresAt) return;
  qrLive.claiming = true;
  try {
    if (plain?.type !== "intro" || typeof plain.addr !== "string") throw new Error("malformed payload");
    const parsed = parseShareableKey(plain.addr);
    if (!parsed) throw new Error("bad address");
    const id = await deriveIdentityPublicId(parsed.x25519PublicKey, parsed.signPublicKey);
    if (id !== msg.from)                          throw new Error("address does not match sender");
    if (!verifyEnvelope(msg, parsed.signPublicKey)) throw new Error("signature invalid");
    if (id === state.publicId || state.contacts[id]) throw new Error("already a contact");
    if (gen !== qrLive.gen || Date.now() >= qrLive.expiresAt) throw new Error("expired mid-claim");
    if (!await addContact(`QR contact ${pid(id)}`, plain.addr, true)) throw new Error("addContact refused it");
    // deviceId/endpointId ride inside the verified payload — same facts a hello carries
    const idLike = s => typeof s === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(s);
    if (idLike(plain.deviceId) && idLike(plain.endpointId)) recordKnownDevice(id, plain.deviceId, undefined, plain.endpointId);
    markOnline(id);
    mlog.info(`← QR_INTRO     from ${pid(id, { deviceId: plain.deviceId, endpointId: plain.endpointId })} — accepted, contact added`);
    disarmQrLive("claimed", { claimedId: id });   // burn: single use
    sendHello(id, "qr-intro", 0);
  } catch(e) {
    if (gen === qrLive.gen) qrLive.claiming = false;   // a failed check never burns the token
    mlog.warn(`← QR_INTRO     from ${pid(msg.from)} — rejected: ${e.message}`);
  }
}

/* ══════════════════════════════════════════
   HELD OUTBOX (6.0.0)
   With no legacy fallback, a message to a contact we hold no send-ready
   session with cannot go anywhere yet. It is NOT dropped and NOT downgraded:
   it is stored locally with status:"waiting" (the UI shows "waiting for
   secure session"), a hello starts the bootstrap, and the message goes out
   the moment a session is ready (flushHeldMessages, hooked into
   storeX4DHSessionRK0 / upgradeX4DHSessionToRK1, with heldTick as the
   backstop for the one transition that has no event: an initiator's RK0
   session ageing out of its handshake window).

   - Order is kept: a new message queues behind earlier held ones even if a
     session is ready by now, and flushing sends oldest first.
   - Only messages THIS device composed are ours to flush (isHeld checks
     deviceId) — a "waiting" status never leaves the device (serialiseMessage),
     but this is the second lock on the door: a sibling must never send it too.
   - Held TEXT survives a reload (the status is in local storage). Held
     audio/image does not: their payload lives only in the in-memory media
     caches, so after a reload there is nothing to send and they become
     "failed" at the next flush.
   - A held message gives up after HELD_MAX_AGE_MS (the relay's own 24h
     app:message TTL) and shows as failed — a message delivered a week late
     out of a forgotten queue is worse than one that visibly failed.
   - Call notices and reactions are NEVER held (sendContent hold:false /
     direct fanout): a "calling…" notice or a delivery ack that arrives hours
     later is wrong, not merely late.
══════════════════════════════════════════ */
const HELD_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const HELD_TICK_MS    = 5_000;
const heldFlushInFlight = new Set();   // contactId — one flush at a time per contact
const heldFlushAgain    = new Set();   // contactId — something arrived mid-flush: go round once more

function isHeld(m) {
  return m.from === state.publicId && m.status === "waiting" && m.deviceId === state.deviceId;
}
function hasHeld(contactId) {
  return !!state.contacts[contactId]?.messages?.some(isHeld);
}

// Send `payload` to `contactId` if a session is ready; otherwise report that
// it must wait. Returns { outcome: "sent" | "failed" | "waiting", fanned }.
// The caller stores the message with status = outcome and, for "waiting",
// does nothing else — flushHeldMessages takes it from there.
async function sendContent(contactId, payload, { hold = true, label = "MSG" } = {}) {
  if (contactId === state.publicId) {
    // Self chat: there is nobody to wait for. No sibling with a session just
    // means nothing to deliver — the note stays local until one exists.
    const fanned = await sendFannedX4DH(contactId, payload);
    return { outcome: ((fanned.x4dhCount === 0 && !fanned.tooBig) || fanned.sent) ? "sent" : "failed", fanned };
  }
  const ready  = readyTargetCount(contactId);
  const queued = hold && hasHeld(contactId);
  if (ready === 0 || queued) {
    if (contactNeedsHello(contactId)) sendHello(contactId, ready === 0 ? "no session" : "queued");
    if (!hold) {
      mlog.warn(`→ ${label.padEnd(13)} to   ${pid(contactId)}  no send-ready session — not held (would be stale by the time it sent)`);
      return { outcome: "failed", fanned: null };
    }
    mlog.info(`→ ${label.padEnd(13)} to   ${pid(contactId)}  waiting for a secure session — held (${ready === 0 ? "no session yet" : "queued behind earlier held messages"})`);
    if (ready > 0) setTimeout(() => flushHeldMessages(contactId, "queued"), 0);   // after the caller has stored the message
    return { outcome: "waiting", fanned: null };
  }
  const fanned = await sendFannedX4DH(contactId, payload);
  return { outcome: fanned.sent ? "sent" : "failed", fanned };
}

// Rebuild the wire payload of a held message from what is stored + the media
// caches. Mirrors exactly what each send path builds at compose time;
// deviceId/endpointId/relay are the CURRENT ones, n/ack pointer/ts/id are the
// ones fixed at compose time (the peer's (id, ts) duplicate guard and its n-gap
// bookkeeping both depend on those staying put). Null when the content is gone.
async function buildHeldPayload(m) {
  const me    = state.contacts[state.publicId];
  const relay = me?.lastRelay ? { wss: me.lastRelay } : undefined;
  const base  = { id: m.id, ts: m.ts, ...(m.sig ? { sig: m.sig } : {}), deviceId: state.deviceId, endpointId: state.endpointId,
                  ...(m.n != null ? { n: m.n } : {}),
                  ...((m.ackDeviceId && m.ackN != null) ? { ackDeviceId: m.ackDeviceId, ackN: m.ackN } : {}),
                  ...(relay ? { relay } : {}) };
  const t = m.type || "text";
  if (t === "text")   return typeof m.text === "string" ? { ...base, text: m.text } : null;
  if (t === "system") return typeof m.text === "string" ? { ...base, type: "system", kind: m.kind || null, text: m.text } : null;
  if (t === "audio" || t === "image") {
    const cached = (t === "audio" ? audioCache : imageCache)[m.id];
    if (!cached) return null;
    try {
      const p = await decryptObject(state.encKey, cached.encBlob);
      return { ...base, type: t, data: p.data, mimeType: p.mimeType };
    } catch(e) { return null; }
  }
  return null;
}

async function flushHeldMessages(contactId, reason) {
  if (heldFlushInFlight.has(contactId)) { heldFlushAgain.add(contactId); return; }
  heldFlushInFlight.add(contactId);
  try {
    do {
      heldFlushAgain.delete(contactId);
      await flushHeldOnce(contactId, reason);
    } while (heldFlushAgain.has(contactId));
  } catch(e) {
    mlog.warn(`HELD       flush failed  ${pid(contactId)}: ${e.message}`);
  } finally {
    heldFlushInFlight.delete(contactId);
  }
}

async function flushHeldOnce(contactId, reason) {
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked) return;
  const held = (contact.messages || []).filter(isHeld)
    .sort((a, b) => (a.ts - b.ts) || (a.id < b.id ? -1 : 1));
  if (!held.length) return;

  let changed = false;
  for (const m of held) {
    if (m.status !== "waiting") continue;
    if (Date.now() - m.ts > HELD_MAX_AGE_MS) {
      m.status = "failed"; changed = true;
      mlog.warn(`HELD       gave up after ${Math.round(HELD_MAX_AGE_MS / 3600000)}h  ${pid(contactId)}  id=${pid(m.id)}`);
      continue;
    }
    const payload = await buildHeldPayload(m);
    if (!payload) {
      m.status = "failed"; changed = true;
      mlog.warn(`HELD       content no longer available (media cache is memory-only)  ${pid(contactId)}  id=${pid(m.id)}`);
      continue;
    }
    if (readyTargetCount(contactId) === 0) break;   // still no session — everything behind this one waits too
    const fanned = await sendFannedX4DH(contactId, payload);
    packetCache[m.id] = { envelope: fanned.envelopes[0] || null, payload };
    m.status = fanned.sent ? "sent" : "failed";
    changed = true;
    mlog.info(`→ HELD→SENT    to   ${pid(contactId)}  type=${m.type || "text"}  id=${pid(m.id)}  ${fanSummary(fanned)}  (${reason})`);
    if (m.status === "sent") sendSelfSync(contactId, m);   // mirror to our other devices now that it has really left
  }

  if (changed) {
    await saveContacts();
    if (state.currentChat === contactId) renderMessages();
    updateContactPreview();
  }
  // Still waiting after a periodic pass: nudge the bootstrap, slowly — and only
  // toward a contact we believe is online. An offline one already has our
  // earlier hello buffered at the relay, and every extra one would push-notify
  // their phone (see the relay side effects under HELLO).
  if (reason === "tick" && state.online.has(contactId) && hasHeld(contactId) && contactNeedsHello(contactId)) sendHello(contactId, "waiting", HELLO_RETRY_MS);
}

function heldTick() {
  if (!state.publicId) return;
  for (const [id, c] of Object.entries(state.contacts)) {
    if (id === state.publicId || !c.messages?.some(isHeld)) continue;
    flushHeldMessages(id, "tick");
  }
}
setInterval(heldTick, HELD_TICK_MS);

/* ══════════════════════════════════════════
   PEER BACKUP DISTRIBUTION
   Protocol (non-self peers):
     1. sender → backup_offer  { from, to, size, ts, sig }
     2. receiver → backup_accept { from, to, ts, sig } (only if willing)
     3. sender → backup_push   { from, to, blob, ts, sig }
   Self-sync skips the offer step (always accepted) and is unaffected by
   anything below — its `from` stays bare state.publicId, unchanged.
   Constrained peers (C64 etc.) can simply never
   send backup_accept and they will never receive blobs.

   As of this pass, the blob offered/pushed to a non-self peer carries
   CONTACTS ONLY — messages: [] on every entry (serialiseContactsForPeers,
   see its own comment). Self-sync's own blob (below, id === state.publicId)
   is untouched and still carries full history. A contact restoring after
   a wipe recovers their contact list from whichever peers still hold a
   copy of them; recovering message HISTORY still relies on the other
   half of each conversation existing on the contact's own device (manual
   SYNC, or normal delivery), same as it always has for a brand-new device
   with nothing local yet.

   `from` on these three types carries our own compound "id::endpointId"
   address (buildAddress) — the ONE deliberate exception to "from always
   stays bare" (see ADDR_SEP's own comment in meshchat-lib.js and
   protocol.md's Compound Addressing section for the general rule this
   departs from). Every other packet type in the app is unaffected.

   Why here specifically: self-sync can wrap deviceId/endpointId inside
   its blob because sender and recipient share one key (same identity).
   app:message can do the same because by the time a message exists, the
   pairwise ECDH key already works. backup_offer has neither guarantee —
   it may be reaching a contact who hasn't added the sender back yet, so
   there may be no shared key material at all. Plaintext-on-the-address is
   the only channel guaranteed to reach a genuinely fresh/not-yet-mutual
   recipient, so that's what carries it here, same tier of exposure the
   relay's own auth-time endpoint_id already has.

   Signed regardless — every send below is signed with the identity's
   Ed25519 key (signHandshakePacket), even though verification is only ever
   POSSIBLE once the recipient already has this sender as a contact (needs
   their signPublicKey, same precondition encryption already has here).
   An unverifiable packet (no sig, or sender unknown) is processed exactly
   as this handshake always has been — bootstrap must keep working. Only
   an ACTIVELY WRONG signature (sig present, sender's key on file, doesn't
   check out — i.e. tampered in transit by the untrusted relay) is treated
   as tampering and dropped, logged either way.

   NOTE: self-sync/backup traffic is deliberately OUT OF SCOPE for the
   X4DH wire-key work above — it stays on state.cryptoKey (the backup
   key) exactly as before. That's a different key hierarchy protecting
   different content (encrypted contact-store snapshots, not live
   message transit) and was never part of what this pass touches.

   Reused (not backup-specific despite the name history) by sync:restore_ack
   and sync:restore_push — both reachable from a non-mutual/unknown sender
   too, via sig:seen's fresh-device bootstrap ping (see handleSignal), so
   they need this exact same soft stance. sync:restore_req is the one
   sibling type that does NOT use this pair — see signRestorePacket below,
   which is deliberately stricter because that type can only ever be
   decrypted by an already-mutual contact in the first place.
══════════════════════════════════════════ */

// `ek` (step 4 — one-shot restore-push wrap, see pendingRestoreEk below)
// is included in the signed set ONLY when the object being signed
// actually carries one. A packet with no `ek` field produces the exact
// same signed payload as before this pass — old clients, and new clients
// that simply aren't using the wrap this round, stay byte-for-byte
// compatible in both signing directions. Only two same-version parties,
// both including `ek`, need to agree on the signed shape — which they do,
// by construction, since both run this same function.
function signHandshakePacket(obj) {
  const { type, from, to, size, ts, blob, ek } = obj;
  const payload = { type, from, to, size: size ?? null, ts, blob: blob || null };
  if (ek !== undefined) payload.ek = ek;
  return signBlob(payload);
}
function verifyHandshakePacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  const { type, from, to, size, ts, blob, ek } = obj;
  const payload = { type, from, to, size: size ?? null, ts, blob: blob || null };
  if (ek !== undefined) payload.ek = ek;
  return verifyBlob(payload, obj.sig, contactSignPublicKey);
}

// Known-sender rule for the contact-path handshake packets (offer / accept /
// push / restore_ack / restore_push). `key` is whatever signPublicKey we hold
// for the claimed sender (contact record, or the opened token on restore_push);
// `verified` is the result of verifyHandshakePacket against it.
//   - no key on file  -> null: a fresh / not-yet-mutual sender cannot be
//     verified and this handshake has always had to let it bootstrap.
//   - key on file     -> the packet MUST verify. Every legitimate sender signs
//     these, so a MISSING signature is as wrong as an invalid one. Treating
//     "no sig" as "unverifiable" let a relay strip `sig` (and `ek`, which is
//     inside the signed set) from a known contact's packet and have it taken
//     down the unverified path: overwrite the backup we hold for them
//     (backup_push), or make us send a backup unwrapped (accept / restore_ack).
// Returns null when the packet may proceed, else a short reason for the log.
function handshakeSigProblem(msg, key, verified) {
  if (!key || verified) return null;
  return msg.sig ? "signature invalid" : "unsigned";
}

// Upper bound on a backup blob we are willing to hold for a contact
// (ciphertext bytes, i.e. blob.data.length). Real backups are kilobytes; this
// only exists so a stored-blob overwrite can't also be used to fill storage.
const MAX_PEER_BACKUP_BYTES = 1024 * 1024;
function peerBackupBlobOk(blob) {
  if (!blob || typeof blob !== "object") return false;
  const d = blob.data;   // int array (<= 0.6.3) or base64url string
  const n = typeof d === "string" ? Math.floor(d.length * 3 / 4) : Array.isArray(d) ? d.length : -1;
  return n >= 0 && n <= MAX_PEER_BACKUP_BYTES;
}

// Tracks which peers we have a pending offer waiting for accept. Bare
// identity, deliberately NOT per-device — the blob offered is the same
// regardless of which of that identity's devices ends up accepting it,
// so there's nothing device-specific to key on at OFFER time. What used
// to matter (and was the bug) is what happens on ACCEPT: see
// handleBackupAccept's own comment on why this entry now survives past
// the first accept it satisfies, for the rest of its TTL.
const pendingBackupOffer = {};   // id → { blob, ts }

/* ══════════════════════════════════════════
   SELF-SYNC BACKUP — key resolution + discovery hello
   The self branch of the backup handshake used to encrypt everything under
   state.cryptoKey, the passphrase-derived backup key: deterministic, so
   recorded traffic plus a later passphrase compromise exposes every full
   push and ack ever sent. It now rides the X4DH self-sessions instead
   (see pushBackupToContacts' self branch for the sending rules).

   decryptSelfBackupBlob mirrors decryptIncomingMessage: the blob carries
   no key hint (deviceId is inside it, by design), so every self-session
   wire key is tried, newest session first, then the backup key last. A
   wrong-key attempt fails cleanly on AES-GCM's tag, so this is a handful
   of rejected decrypts at worst, never a false positive. Returns
   wireDeviceId = the sibling whose session key worked, or null if it was
   the backup key. Throws if every candidate fails.
══════════════════════════════════════════ */
const isIdLike = (s) => typeof s === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(s);

const SELF_HELLO_COOLDOWN_MS = 60_000;   // discovery hello is tiny, but backup cycles fire on every couple of messages — don't spam siblings with acks
let   lastSelfHelloSent      = 0;

async function decryptSelfBackupBlob(blob, aad) {
  const sessions   = state.x4dhSessions[state.publicId] || {};
  const candidates = Object.entries(sessions)
    .sort(([, a], [, b]) => (b.establishedAt || 0) - (a.establishedAt || 0));
  for (const [theirDeviceId] of candidates) {
    for (const { key, label } of await getAuxDecryptKeys(state.publicId, theirDeviceId)) {
      try {
        const plain = await decryptObject(key, blob, aad);
        // self blobs carry no signature, but AES-GCM success under RK1 is the
        // same proof of possession — see confirmX4DHPeerKey
        if (label === "current") await confirmX4DHPeerKey(state.publicId, theirDeviceId);
        return { plain, wireDeviceId: theirDeviceId };
      } catch(e) { /* wrong key — try the next generation / sibling */ }
    }
  }
  return { plain: await decryptObject(state.cryptoKey, blob, aad), wireDeviceId: null };
}

// Receive side of the discovery hello. Learns the sibling (which can
// trigger X4DH bootstrap via recordKnownDevice) and answers with a small
// targeted ack. Under a session key — and with our fingerprint — if we
// already hold a session with that device; otherwise a content-free ack
// (deviceId + endpointId only) under the backup key.
async function handleSelfHello(plain) {
  if (plain.deviceId === state.deviceId) return;   // own echo
  if (isDuplicateInbound(`self_hello:${plain.deviceId}`)) {
    mlog.debug(`← BACKUP_HELLO from self  ${pid(state.publicId, { deviceId: plain.deviceId })} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }
  const helloEndpoint = isIdLike(plain.endpointId) ? plain.endpointId : undefined;
  mlog.info(`← BACKUP_HELLO from self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: helloEndpoint })}`);
  recordKnownDevice(state.publicId, plain.deviceId, undefined, helloEndpoint);

  const sessionKey = await getAuxSendKey(state.publicId, plain.deviceId);
  const ackPayload = { deviceId: state.deviceId, endpointId: state.endpointId };
  if (sessionKey) ackPayload.fingerprint = await computeBackupFingerprint();
  const ackTo   = buildAddress(state.publicId, helloEndpoint);
  const ackBlob = await encryptObject(sessionKey || state.cryptoKey, ackPayload, envelopeAad("sync:backup_accept", state.publicId, ackTo));
  sendSignal({ type: "sync:backup_accept", from: state.publicId, to: ackTo, blob: ackBlob });
  mlog.debug(`→ BACKUP_ACK   to self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: helloEndpoint })} — ${sessionKey ? "session key, with fingerprint" : "content-free"}`);
}

async function pushBackupToContacts(blob) {
  for (const id of Object.keys(state.contacts)) {
	const contact = state.contacts[id];
    const onOwnRelay = state.online.has(id) && 
	  (!contact.lastRelay || contact.lastRelay === state.contacts[state.publicId]?.lastRelay);
	const hasOpenRelay = contact.lastRelay && 
	  relayConns[relayHostname(contact.lastRelay)]?.outbound;
	if (!onOwnRelay && !hasOpenRelay) continue;

	if (id === state.publicId) {
		// self-sync: no negotiation needed, push directly — but NEVER under the
		// deterministic backup key alone. A full push carries serialiseContacts()
		// (contacts + recent messages), and recorded traffic plus a later
		// passphrase compromise would hand all of it over. So:
		//
		//   - A sibling we know (fresh, endpointId on file) AND hold an X4DH
		//     self-session with gets a TARGETED full push encrypted under that
		//     session's static aux key (getAuxSendKey; since R1 app:message rides one-time
		//     chain keys, and this headerless traffic keeps the aux key). Skipped when its fingerprint (learned
		//     from an ack) already matches ours.
		//   - Anything we can't do that for — no sibling known yet, one whose
		//     endpointId is unknown or stale, or one with no session yet — gets
		//     a content-free discovery HELLO instead: { deviceId, endpointId,
		//     hello:true } under the backup key, broadcast to our own identity.
		//     No contacts, no fingerprint. The hello's only job is to let
		//     siblings learn this device (recordKnownDevice), which is what
		//     bootstraps the X4DH self-session the next push rides.
		//
		// Cost of this: a brand-new sibling gets contacts from the next push
		// after its session exists, not instantly. (A genuinely wiped device
		// still restores immediately via the wrapped restore_ack/restore_push
		// path, which is unaffected.) The hello still exposes the
		// deviceId<->endpointId link to anyone holding recorded traffic plus
		// the passphrase — metadata only, accepted for the discovery step.
		try {
			const fingerprint = await computeBackupFingerprint();
			const { targeted, needsBroadcast } = resolveDeviceTargets(state.publicId);
			let sent = 0, current = 0, noSession = 0, stale = 0;
			const siblingInfo = state.knownDevices[state.publicId] || {};
			let selfPayload = null;

			for (const { deviceId: devId, endpointId: devEndpoint } of targeted) {
				if (state.knownDeviceFingerprints[devId] === fingerprint) { current++; continue; }
				// A sibling not heard from within FANOUT_STALE_MS is skipped: it gets nothing until it
				// comes back (its own traffic refreshes lastSeen, so the next cycle includes it again).
				// Counted separately so it neither triggers a hello nor reads as "current".
				if ((Date.now() - (siblingInfo[devId]?.lastSeen || 0)) > FANOUT_STALE_MS) { stale++; continue; }
				const wireKey = await getAuxSendKey(state.publicId, devId);
				if (!wireKey) { noSession++; continue; }
				// deviceId/endpointId/fingerprint ride INSIDE the encrypted blob, never
				// as outer envelope fields (an unsigned outer field is silently
				// rewritable by the relay). Self-sync backup packets carry no `sig`,
				// so this is tamper-EVIDENCE (AES-GCM) rather than the sender
				// authentication app:message's Ed25519 signature provides.
				if (!selfPayload) selfPayload = {
					deviceId: state.deviceId, endpointId: state.endpointId, fingerprint,
					contacts: serialiseContacts(),
				};
				const pushTo = buildAddress(id, devEndpoint);
				const blob = await encryptObject(wireKey, selfPayload, envelopeAad("sync:backup_push", state.publicId, pushTo));
				sendSignal({ type: "sync:backup_push", from: state.publicId, to: pushTo, blob });
				sent++;
				mlog.info(`→ BACKUP_PUSH  to self — targeted, session key  ${pid(state.publicId, { deviceId: devId, endpointId: devEndpoint })}`);
			}

			const wantsHello = needsBroadcast || noSession > 0;
			if (wantsHello && (Date.now() - lastSelfHelloSent) > SELF_HELLO_COOLDOWN_MS) {
				lastSelfHelloSent = Date.now();
				const helloBlob = await encryptObject(state.cryptoKey, {
					deviceId: state.deviceId, endpointId: state.endpointId, hello: true,
				}, envelopeAad("sync:backup_push", state.publicId, id));
				sendSignal({ type: "sync:backup_push", from: state.publicId, to: id, blob: helloBlob });
				mlog.info(`→ BACKUP_PUSH  to self — content-free hello  (${needsBroadcast ? "device(s) unknown/unresolved/stale" : ""}${needsBroadcast && noSession ? ", " : ""}${noSession ? noSession + " without a session yet" : ""})`);
			}
			if (!sent && !wantsHello) {
				mlog.debug(`→ BACKUP_PUSH  to self — nothing to send (${current} sibling(s) already current, ${stale} stale)`);
			}
		} catch(e) {
			mlog.warn(`→ BACKUP_PUSH  to self — failed: ${e.message}`);
		}
		continue;
    }

    // estimate wire size before sending
    const size = JSON.stringify(blob).length;
    const offerTs = Date.now();
    pendingBackupOffer[id] = { blob, ts: offerTs };
    const offerObj = { type: "sync:backup_offer", from: buildAddress(state.publicId, state.endpointId), to: id, size, ts: offerTs };
    offerObj.sig = signHandshakePacket(offerObj);
    sendSignal(offerObj);
    mlog.info(`→ BACKUP_OFFER to   ${pid(id)}  size=${size}`);
  }
}

// replyAddress(fromId, fromEndpoint, verified) — where a REPLY in the
// backup/restore handshake family should be addressed.
//
// These handshakes open with a packet addressed to a bare identity, which
// the relay fans out to every live session under it. Everything that
// answers it used to be addressed bare too, so with two devices under one
// identity every reply also fanned out — and each reply is wrapped for ONE
// specific one-shot ephemeral, so the copy landing on the wrong device (or
// arriving at a slot keyed for a different device) could never unwrap.
// The opening packet's `from` already names the exact device that sent it
// ("id::endpointId"), so once its signature has verified, answer that one
// device only: one packet in, one reply out, one matching ephemeral.
//
// Falls back to the bare identity when the sender's endpoint is unknown
// (older client) or the packet couldn't be verified (fresh/not-yet-mutual
// sender) — an unverified endpoint suffix isn't trusted for anything, same
// rule the log annotation already follows. Bare fallback keeps bootstrap
// working exactly as before; multiple responders are unavoidable there, and
// pendingEkCandidates' broad search is what covers that case.
function replyAddress(fromId, fromEndpoint, verified) {
  return (verified && fromEndpoint) ? buildAddress(fromId, fromEndpoint) : fromId;
}

async function handleBackupOffer(msg) {
  if (!msg.from || !msg.size || !isAddressedToMe(msg.to)) return;
  const { id: fromId, endpoint: fromEndpoint } = parseAddress(msg.from);
  if (!fromId) { mlog.warn(`← BACKUP_OFFER  bad 'from' address, dropped`); return; }
  if (state.contacts[fromId]?.blocked) return;

  // Verification is only possible once we already have this sender as a
  // contact (their signPublicKey) — a genuinely fresh/not-yet-mutual
  // sender can still reach us here, same as this handshake has always
  // allowed. Only an ACTIVE verification failure (sig present, key on
  // file, doesn't check out) is treated as tampering and dropped.
  const contact    = state.contacts[fromId];
  const verifiable = !!(msg.sig && contact?.signPublicKey);
  const verified   = verifiable && verifyHandshakePacket(msg, contact.signPublicKey);
  const sigProblem = handshakeSigProblem(msg, contact?.signPublicKey, verified);
  if (sigProblem) {
    mlog.warn(`← BACKUP_OFFER from ${pid(fromId)} — ${sigProblem}, dropped`);
    return;
  }

  // Second trigger for the cross-relay bootstrap — see
  // pingRestoreIfFreshStranger. A fresh device accepts this offer from a
  // stranger and then drops the push (nothing to store it under); the offer
  // is still useful as proof the holder is reachable, so ping before the
  // dedup below can suppress anything.
  if (!contact) pingRestoreIfFreshStranger(fromId, "backup_offer");

  // Dedup AFTER verification, keyed on the sender's endpoint once verified.
  // Accepts are now targeted at the one device that offered (see
  // replyAddress), so a second, genuinely distinct sibling device offering
  // within the same few seconds MUST get its own accept — an identity-level
  // key here would swallow it as a "duplicate" and that device would never
  // receive an accept at all (before targeting, the first device's
  // broadcast accept happened to cover it by accident).
  const offerDedupKey = `backup_offer:${fromId}${verified && fromEndpoint ? ":" + fromEndpoint : ""}`;
  if (isDuplicateInbound(offerDedupKey)) {
    mlog.debug(`← BACKUP_OFFER from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }
  markOnline(fromId);

  // accept unconditionally — a constrained peer would simply not implement this handler
  mlog.info(`← BACKUP_OFFER from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})}  size=${msg.size}  sig:${verified ? "✓" : "·"} — accepting`);
  const acceptTs  = Date.now();
  const acceptObj = { type: "sync:backup_accept", from: buildAddress(state.publicId, state.endpointId), to: replyAddress(fromId, fromEndpoint, verified), ts: acceptTs };
  if (verified) attachBackupEk(acceptObj, fromId, fromEndpoint);
  acceptObj.sig = signHandshakePacket(acceptObj);
  sendSignal(acceptObj);
}

async function handleBackupAccept(msg) {
  if (!msg.from || !isAddressedToMe(msg.to)) return;
  const { id: fromId, endpoint: fromEndpoint } = parseAddress(msg.from);
  if (!fromId) return;
  markOnline(fromId);   // covers both branches below — self-sync's own `from` is always bare, so fromId === msg.from there

  // device-fingerprint ack (self-sync freshness tracking) — disambiguated
  // from the normal contact-offer accept by the presence of `blob`, which
  // the regular contact handshake (handleBackupOffer's reply, just above)
  // never sets. deviceId/endpointId/fingerprint no longer appear as outer
  // fields at all — see the push side's comment for why — so blob presence
  // is the only signal left to branch on here.
  if (msg.blob) {
    try {
      // Same key resolution as the push side: session keys first, backup key
      // last. A content-free ack (reply to a discovery hello, sent before a
      // session exists) simply carries no fingerprint.
      const { plain, wireDeviceId } = await decryptSelfBackupBlob(msg.blob, envelopeAad(msg.type, msg.from, msg.to));
      if (!plain?.deviceId || plain.deviceId === state.deviceId) return;  // malformed, or own echo (shouldn't happen)
      if (!isIdLike(plain.deviceId)) return;
      if (wireDeviceId && plain.deviceId !== wireDeviceId) {
        mlog.warn(`← BACKUP_ACK   from self — decrypted under ${pid(wireDeviceId)}'s session key but payload claims deviceId=${pid(plain.deviceId)}, dropped`);
        return;
      }
      // Self-sync carries no signature to verify (see protocol.md), so
      // deviceId — trustworthy the moment decrypt succeeds, since decrypt
      // itself requires a key only this identity's own devices hold — is
      // what dedup keys on here instead of an endpoint.
      // Keyed on whether the ack carries a fingerprint: a content-free ack
      // (reply to a discovery hello) must not shadow a real fingerprint ack
      // arriving moments later from the same sibling, or we'd lose the
      // "this device is current" fact and re-push for nothing.
      if (isDuplicateInbound(`backup_accept_self:${plain.deviceId}${plain.fingerprint ? "" : ":nofp"}`)) {
        mlog.debug(`← BACKUP_ACK   from self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: plain.endpointId })} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
        return;
      }
      const ackEndpoint = isIdLike(plain.endpointId) ? plain.endpointId : undefined;
      // Always learn the sibling — this is what lets a content-free hello
      // bootstrap a self X4DH session (recordKnownDevice → maybeTriggerX4DHPropose).
      recordKnownDevice(state.publicId, plain.deviceId, undefined, ackEndpoint);
      if (plain.fingerprint) {
        state.knownDeviceFingerprints[plain.deviceId] = plain.fingerprint;
        mlog.debug(`← BACKUP_ACK   from self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: ackEndpoint })} — fingerprint recorded${wireDeviceId ? "  (session key)" : ""}`);
      } else {
        mlog.debug(`← BACKUP_ACK   from self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: ackEndpoint })} — content-free ack, device learned`);
      }
    } catch(e) {
      mlog.warn(`← BACKUP_ACK   decrypt failed`);
    }
    return;
  }

  // plain contact-offer accept — from here down mirrors handleBackupOffer's
  // verification stance exactly: unverifiable (no sig / sender not yet a
  // contact) proceeds as this handshake always has; an ACTIVE verification
  // failure is dropped.
  const contact    = state.contacts[fromId];
  const verifiable = !!(msg.sig && contact?.signPublicKey);
  const verified   = verifiable && verifyHandshakePacket(msg, contact.signPublicKey);
  // Known sender => must verify (see handshakeSigProblem). Dropped BEFORE the
  // dedup stamp below: isDuplicateInbound stamps on every call, so an unsigned
  // packet reaching it would burn the bare-identity slot.
  const sigProblem = handshakeSigProblem(msg, contact?.signPublicKey, verified);
  if (sigProblem) {
    mlog.warn(`BACKUP_ACCEPT  from ${pid(fromId)} — ${sigProblem}, dropped`);
    return;
  }
  // Endpoint-aware once verified — otherwise a second of the sender's own
  // devices genuinely accepting within the same few seconds would collapse
  // into one identity-level dedup slot and get silently swallowed as a
  // "duplicate" of the first, the same cross-device suppression bug the
  // restore-cooldown split fixed. Falls back to bare fromId when
  // unverified, same tier as everywhere else in this handshake family.
  const dedupKey = `backup_accept:${fromId}${verified && fromEndpoint ? ":" + fromEndpoint : ""}`;
  if (isDuplicateInbound(dedupKey)) {
    mlog.debug(`BACKUP_ACCEPT  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }

  const pending = pendingBackupOffer[fromId];
  if (!pending) {
    mlog.debug(`BACKUP_ACCEPT  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — no pending offer, ignored`);
    return;
  }
  // honour TTL — don't send a stale blob
  if (Date.now() - pending.ts > BACKUP_OFFER_TTL) {
    delete pendingBackupOffer[fromId];
    mlog.warn(`BACKUP_ACCEPT  from ${pid(fromId)} — offer expired, ignored`);
    return;
  }
  // Wrap (same one-shot ephemeral mechanism as the restore-push wrap —
  // see pendingBackupEk above). Only when the OFFER's ack verified and
  // carried an ephemeral (handleBackupOffer only attaches one when
  // `verified` there was true, so msg.ek here already implies that —
  // this re-check just keeps the gate explicit and self-contained rather
  // than relying on the sender having done the right thing). Wrap
  // failure falls back to sending the plain blob rather than dropping it
  // — the recipient still needs their backup stored, and unwrapped is
  // exactly today's behavior, not a downgrade below anything working now.
  let outBlob = pending.blob, ek = null;
  if (verified && msg.ek) {
    try {
      const theirEk = toBytes(msg.ek, 32);
      const { priv, pub } = generateX25519Ephemeral();
      const shared  = x25519.getSharedSecret(priv, theirEk);
      const wrapKey = await deriveEphemeralWrapKey(shared);
      outBlob = await encryptObject(wrapKey, pending.blob);
      ek = b64e(pub);
    } catch(e) {
      mlog.warn(`BACKUP_PUSH    wrap failed for ${pid(fromId)}, sending unwrapped: ${e.message}`);
      outBlob = pending.blob; ek = null;
    }
  }
  // Deliberately NOT deleted here anymore. backup_offer's `to` is a bare
  // identity, so it broadcasts to every live session under it — an
  // identity running two-plus devices legitimately produces two-plus
  // independent accepts in reply to the ONE offer, each with its own ek.
  // Consuming pendingBackupOffer[fromId] on the first accept meant only
  // ONE of those devices ever got a push generated for it at all; the
  // rest found nothing here (a debug-only "no pending offer, ignored"
  // line above) and simply never received a working backup — no crash,
  // just a device that silently never got backed up until some later
  // offer cycle happened to have it accept first instead. The blob itself
  // (`pending.blob`) is identical no matter which device accepts, so
  // there's no correctness reason to serve only one; each accept within
  // the TTL window above now gets its own push, wrapped with THAT
  // accept's own ek. The entry is cleared only by the expiry check above
  // once BACKUP_OFFER_TTL has genuinely passed, or implicitly replaced
  // the next time pushBackupToContacts sends a fresh offer.
  const pushTs  = Date.now();
  const pushObj = { type: "sync:backup_push", from: buildAddress(state.publicId, state.endpointId), to: replyAddress(fromId, fromEndpoint, verified), blob: outBlob, ts: pushTs };
  if (ek) pushObj.ek = ek;
  pushObj.sig = signHandshakePacket(pushObj);
  sendSignal(pushObj);
  mlog.info(`→ BACKUP_PUSH  to   ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})}  sig:${verified ? "✓" : "·"} — accepted${ek ? "  +wrap" : ""}`);
}

async function handleBackupPush(msg) {
  if (!msg.from || !msg.blob || !isAddressedToMe(msg.to)) return;
  const { id: fromId, endpoint: fromEndpoint } = parseAddress(msg.from);
  if (!fromId) return;
  if (state.contacts[fromId]?.blocked) return;
  markOnline(fromId);   // self-sync's own `from` is always bare, so fromId === msg.from there

	if (fromId === state.publicId) {
		try {
		  // Key resolution: any X4DH self-session wire key first, backup key
		  // last — see decryptSelfBackupBlob. wireDeviceId is set only when a
		  // session key was the one that worked.
		  const { plain, wireDeviceId } = await decryptSelfBackupBlob(msg.blob, envelopeAad(msg.type, msg.from, msg.to));
		  if (typeof plain !== "object" || plain === null || Array.isArray(plain)) return;

		  // Content-free discovery hello — { deviceId, endpointId, hello:true },
		  // no contacts, no fingerprint. See pushBackupToContacts' self branch.
		  // A genuine contacts map can never be mistaken for this: its keys are
		  // publicIds, and `contacts` must be absent.
		  if (plain.hello === true && isIdLike(plain.deviceId) && !plain.contacts) {
			await handleSelfHello(plain);
			return;
		  }

		  // Two self-push shapes share this handler: the periodic full-
		  // backup push, wrapped as { deviceId, endpointId, fingerprint,
		  // contacts } (see pushBackupToContacts) — and the RETIRED pushMiniBackup's (still
		  // accepted here so older clients' pushes keep working)
		  // slim single-contact push, still a bare { contactId: {...} }
		  // map with no deviceId/fingerprint at all, since it never
		  // participated in the fingerprint-tracking dance. Disambiguated
		  // by a string deviceId alongside an object contacts — never
		  // ambiguous with a genuine contacts map, whose top-level keys
		  // are publicIds, never the literal string "deviceId".
		  const isWrapped   = typeof plain.deviceId === "string" && typeof plain.contacts === "object";
		  const contactsMap = isWrapped ? plain.contacts : plain;

		  // own-echo guard — only ever meaningful for the wrapped shape; a
		  // mini-backup carries no deviceId to compare and was never
		  // subject to this guard even before deviceId moved inside the blob.
		  if (isWrapped && plain.deviceId === state.deviceId) return;

		  // Same cross-check receiveMessage does: a decrypt under a specific
		  // sibling's session key can only have been produced by that device
		  // pair, so the payload's own deviceId claim must agree.
		  if (isWrapped && wireDeviceId && plain.deviceId !== wireDeviceId) {
			mlog.warn(`← BACKUP_PUSH  from self — decrypted under ${pid(wireDeviceId)}'s session key but payload claims deviceId=${pid(plain.deviceId)}, dropped`);
			return;
		  }
		  // A full push under the static backup key is what a pre-0.5.7 sibling
		  // sent. Those can no longer arrive here (self blobs are envelope-bound
		  // since 0.5.7), so this only fires for a modified client — logged, not dropped.
		  if (isWrapped && !wireDeviceId) {
			mlog.info(`← BACKUP_PUSH  from self — full push under static backup key (legacy sender)`);
		  }

		  // Dedup on deviceId, same reasoning as handleBackupAccept's self
		  // branch — no signature on self-sync traffic to key an endpoint
		  // check off, but decrypt succeeding already proves it's genuinely
		  // one of our own devices. Skipped for a mini-backup (isWrapped
		  // false): no deviceId to key on there, and re-merging the same
		  // slim single-contact push twice is a harmless no-op anyway.
		  if (isWrapped && isDuplicateInbound(`backup_push_self:${plain.deviceId}`)) {
			mlog.debug(`← BACKUP_PUSH  from self  ${pid(state.publicId, { deviceId: plain.deviceId, endpointId: plain.endpointId })} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
			return;
		  }

		  const restored      = await deserialiseContacts(contactsMap);
		  const prevSelfRelay = state.contacts[state.publicId]?.lastRelay;
		  for (const [id, contact] of Object.entries(restored)) {
			if (!state.contacts[id]) state.contacts[id] = contact;
			else {
			  mergeContactMeta(state.contacts[id], contact);
			  state.contacts[id].messages = mergeMessages(state.contacts[id].messages, contact.messages);
			  reconcileDeliveryStatus(state.contacts[id]);
			  reconcileMissingDevices(state.contacts[id]);
			}
		  }
		  await saveContacts();
		  renderContactList();
		  if (state.currentChat) renderMessages();
		  mlog.info(`← BACKUP_PUSH  from self  ${isWrapped ? pid(state.publicId, { deviceId: plain.deviceId, endpointId: plain.endpointId }) : pid(state.publicId)} — merged other-me`);
		  if (state.contacts[state.publicId]?.lastRelay !== prevSelfRelay) {
			mlog.info(`BACKUP_PUSH    self relay changed via other device — rebooting signal`);
			rebootSignal();
		  }

		  if (!isWrapped) return;   // mini-backup — no fingerprint tracking, no ack, done here

		  // record sender's fingerprint, then ack back with our own post-merge
		  // fingerprint — reuses backup_accept's shape, disambiguated (on the
		  // receiving end, in handleBackupAccept) by the presence of `blob`,
		  // which the normal contact handshake never sets.
		  if (plain.fingerprint) {
			state.knownDeviceFingerprints[plain.deviceId] = plain.fingerprint;
			recordKnownDevice(state.publicId, plain.deviceId, undefined, plain.endpointId);
		  }
		  const ownFingerprint = await computeBackupFingerprint();
		  // plain.endpointId just arrived on this very push — target the
		  // ack straight back to the device that sent it when we have
		  // it, rather than broadcasting a small ack to every live
		  // self-session. Falls back to broadcast if this particular
		  // push came from an endpointId-less sender (older client).
		  // deviceId/endpointId/fingerprint ride inside the ack's own
		  // small encrypted blob, same reasoning as the push above — the
		  // `to` address's optional "::endpointId" unit stays outside
		  // since the relay genuinely needs it to route.
		  // Ack under the same class of key the push arrived under: a session
		  // key when the sender used one, the backup key otherwise (an older
		  // sender can only decrypt that).
		  const ackKey  = wireDeviceId ? await getAuxSendKey(state.publicId, wireDeviceId) : null;
		  const ackTo   = buildAddress(state.publicId, plain.endpointId);
		  const ackBlob = await encryptObject(ackKey || state.cryptoKey, {
			  deviceId: state.deviceId, endpointId: state.endpointId, fingerprint: ownFingerprint,
		  }, envelopeAad("sync:backup_accept", state.publicId, ackTo));
		  sendSignal({ type: "sync:backup_accept", from: state.publicId, to: ackTo, blob: ackBlob });
		  mlog.debug(`→ BACKUP_ACK   to self  ${plain.endpointId ? pid(state.publicId, { deviceId: plain.deviceId, endpointId: plain.endpointId }) : pid(state.publicId)} — fingerprint ${ownFingerprint}${plain.endpointId ? "" : "  (broadcast — sender endpoint unknown)"}`);
		} catch(e) {
		  mlog.warn(`← BACKUP_PUSH  from self — decrypt failed`);
		}
		return;
	}

  if (!state.contacts[fromId]) {
    mlog.warn(`← BACKUP_PUSH  from ${pid(fromId)} — unknown contact, dropped`);
    return;
  }

  // Same verification stance as handleBackupOffer/handleBackupAccept:
  // unverifiable (no sig, or we somehow have no signPublicKey on file
  // despite having a contact record) proceeds as always; an ACTIVE
  // verification failure — sig present, key on file, doesn't check out —
  // is treated as tampering and dropped.
  const contact    = state.contacts[fromId];
  const verifiable = !!(msg.sig && contact.signPublicKey);
  const verified   = verifiable && verifyHandshakePacket(msg, contact.signPublicKey);
  // Known sender => must verify (see handshakeSigProblem). This is the packet
  // that OVERWRITES the backup we hold for them, and on the unwrapped path
  // nothing else authenticates it. Dropped before the dedup stamp, which
  // would otherwise be burned by an unsigned packet.
  const sigProblem = handshakeSigProblem(msg, contact.signPublicKey, verified);
  if (sigProblem) {
    mlog.warn(`← BACKUP_PUSH  from ${pid(fromId)} — ${sigProblem}, dropped`);
    return;
  }
  if (!peerBackupBlobOk(msg.blob)) {
    mlog.warn(`← BACKUP_PUSH  from ${pid(fromId)} — blob malformed or over ${MAX_PEER_BACKUP_BYTES} bytes, dropped`);
    return;
  }
  // Endpoint-aware once verified — see handleBackupAccept's dedupKey
  // comment for why bare fromId alone would risk swallowing a second,
  // genuinely distinct sibling device's push.
  const dedupKey = `backup_push:${fromId}${verified && fromEndpoint ? ":" + fromEndpoint : ""}${ekDedupTag(msg.ek)}`;
  if (isDuplicateInbound(dedupKey)) {
    mlog.debug(`← BACKUP_PUSH  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }

  // Unwrap — same one-shot mechanism as the restore-push wrap. What ends
  // up in peerBackups is always the PLAIN inner blob, exactly as before
  // this pass: the wrap is transport-only and never touches what's kept
  // at rest (peerBackups is itself still an opaque blob to us regardless,
  // encrypted under the SENDER's own key — this unwrap only strips the
  // outer transport layer we're able to see, not the inner one we can't).
  let storedBlob = msg.blob;
  const viaWrap = !!msg.ek;
  if (viaWrap) {
    // Trial-decrypt against every live candidate for this slot (device-
    // specific ones first, only meaningful once verified, then the bare-
    // identity fallback ones) — see this map's own header comment for
    // why a single stored ephemeral isn't enough: more than one sibling
    // can legitimately answer the same accept, each with its own ek.
    // AES-GCM's auth tag fails a wrong candidate cleanly, so this costs
    // at most a handful of failed attempts, never a false positive. A
    // successful match is deliberately NOT removed here — see the header
    // comment's note on why a matched candidate must stay usable for
    // whatever OTHER reply is still in flight to the same broadcast ack.
    const candidates = pendingEkCandidates(pendingBackupEk, fromId, verified ? fromEndpoint : null);
    if (!candidates.length) {
      mlog.warn(`← BACKUP_PUSH  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — wrap present but no pending ephemeral for ${pid(fromId)}, dropped`);
      return;
    }
    const theirEk = tryBytes(msg.ek, 32);
    if (!theirEk) {
      mlog.warn(`\u2190 BACKUP_PUSH  from ${pid(fromId)} \u2014 wrap key malformed, dropped`);
      return;
    }
    let matched = false;
    for (const candidate of candidates) {
      try {
        const shared  = x25519.getSharedSecret(candidate.priv, theirEk);
        const wrapKey = await deriveEphemeralWrapKey(shared);
        storedBlob = await decryptObject(wrapKey, msg.blob);
        matched = true;
        break;
      } catch(e) { /* wrong candidate — try the next one */ }
    }
    if (!matched) {
      mlog.warn(`← BACKUP_PUSH  from ${pid(fromId)} — unwrap failed against ${candidates.length} candidate(s), dropped`);
      return;
    }
  }

  if (!peerBackupBlobOk(storedBlob)) {
    mlog.warn(`← BACKUP_PUSH  from ${pid(fromId)} — unwrapped blob malformed or over ${MAX_PEER_BACKUP_BYTES} bytes, dropped`);
    return;
  }
  state.peerBackups[fromId] = storedBlob;
  savePeerBackups();
  mlog.info(`← BACKUP_PUSH  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})}  sig:${verified ? "✓" : "·"} — stored${viaWrap ? "  +wrap" : ""}`);

  // token exchange — one time only
  if (!state.peerTokens[fromId]) {
    // Remember that WE asked — handleTokenResponse only accepts a token
    // that answers a request still in flight (see TOKEN_REQ_TTL_MS).
    pendingTokenReq.set(fromId, Date.now());
    sendSignal({ type: "sync:token_req", from: state.publicId, to: fromId });
    mlog.info(`→ TOKEN_REQ    to   ${pid(fromId)} — no token yet`);
  }
}

/* ══════════════════════════════════════════
   RESTORE TOKEN — hygiene pass (step 1 of making the token "proper")
   What a token is: a small record ALICE seals under her own backup key
   and hands to Bob when he stores her backup. Only her passphrase-derived
   key can open it, so opening it later proves "I issued this" without
   any signature. What's inside is Bob's shareableKey as Alice knows it —
   i.e. everything needed to rebuild Bob (X25519 key, signing key, relay).

   This pass changes only how tokens are ISSUED, STORED and CHECKED. It
   does not change what a restore does with one (that's the later
   bootstrap step). Three fixes:
     1. token_resp is now signed, and only accepted from a known contact
        while a token_req of ours is still in flight. Before, ANY authed
        sender could plant a junk token; handleTokenResponse keeps only
        the first token per sender, so a planted one stuck forever and
        Alice then dropped every restore_req Bob sent with it (silent,
        permanent, and worse than having no token at all).
     2. Issued tokens carry { v: 2, shareableKey } only. `name` was
        Alice's private label for Bob and `date` was never read by
        anything — both just leaked into an outer plaintext field. Old
        tokens (with name/date) still validate: only shareableKey is read.
     3. A token only counts if the key inside it derives to msg.from
        (tokenBoundId). Before, any token Alice ever issued to anyone was
        accepted from anyone who held the bytes. And a bad token no
        longer aborts the restore for a known contact — it is treated as
        no token (see handleRestoreRequest).
══════════════════════════════════════════ */
const TOKEN_REQ_TTL_MS = 60_000;      // how long a token_req of ours stays "in flight" for handleTokenResponse
const pendingTokenReq  = new Map();   // contactId → timestamp of our outstanding token_req

// Same shape/pattern as signRestorePacket. `token` is the sealed { v, iv, data }
// object itself — the ciphertext is INSIDE the signature, so a relay can't
// swap it. Old clients send no sig/ts at all; those fail verification and
// are ignored (restore still works between that pair, just without a token).
function signTokenPacket(obj) {
  const { type, from, to, ts, token } = obj;
  return signBlob({ type, from, to, ts, token: token || null });
}
function verifyTokenPacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  const { type, from, to, ts, token } = obj;
  return verifyBlob({ type, from, to, ts, token: token || null }, obj.sig, contactSignPublicKey);
}

// Derives the publicId of whoever a decrypted token was issued FOR, from
// the two public keys inside its shareableKey — the same derivation
// addContact uses. Throws on anything malformed; callers catch and treat
// that as "no usable token".
async function tokenBoundId(tokenPlain) {
  const key = tokenPlain?.shareableKey;
  if (typeof key !== "string") throw new Error("missing shareableKey");
  const parts = key.split(".");
  if (parts.length < 2) throw new Error("malformed shareableKey");
  const x25519PublicKey = base64ToRaw(parts[0]);
  const signPublicKey   = base64ToRaw(parts[1]);
  if (x25519PublicKey.length !== 32 || signPublicKey.length !== 32) throw new Error("bad key length");
  return deriveIdentityPublicId(x25519PublicKey, signPublicKey);
}

async function handleTokenRequest(msg) {
  if (!msg.from || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  markOnline(msg.from);
  mlog.info(`← TOKEN_REQ    from ${pid(msg.from)} — generating token`);
  const token = await encryptObject(state.cryptoKey, { v: 2, shareableKey: contact.shareableKey });
  const tokenRespObj = { type: "sync:token_resp", from: state.publicId, to: msg.from, ts: Date.now(), token };
  tokenRespObj.sig = signTokenPacket(tokenRespObj);
  const viaRelayResp = sendToRelay(msg.from, tokenRespObj, false);
  if (!viaRelayResp) sendSignal(tokenRespObj);
  mlog.info(`→ TOKEN_RESP   to   ${pid(msg.from)}  via=${viaRelayResp ? "relay" : "signal(fallback)"}`);
}

async function handleTokenResponse(msg) {
  if (!msg.from || !msg.token || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) {
    mlog.warn(`← TOKEN_RESP   from ${pid(msg.from)} — not a contact, ignored`);
    return;
  }
  const askedAt = pendingTokenReq.get(msg.from);
  if (!askedAt || (Date.now() - askedAt) > TOKEN_REQ_TTL_MS) {
    mlog.warn(`← TOKEN_RESP   from ${pid(msg.from)} — unsolicited (no token_req in flight), ignored`);
    return;
  }
  if (!verifyTokenPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← TOKEN_RESP   from ${pid(msg.from)} — signature missing or invalid, ignored`);
    return;
  }
  pendingTokenReq.delete(msg.from);
  if (state.peerTokens[msg.from]) {
    mlog.debug(`TOKEN_RESP     from ${pid(msg.from)} — already have token, ignored`);
    return;
  }
  state.peerTokens[msg.from] = msg.token;
  savePeerTokens();
  mlog.info(`← TOKEN_RESP   from ${pid(msg.from)}  sig:✓ — stored`);
}
/* ══════════════════════════════════════════
   RESTORE PUSH WRAP — ephemeral (step 4 of the restore-token work)
   Protects the inner passphrase-encrypted backup blob against a passive
   wire recording that's later paired with a leaked passphrase. The inner
   blob is untouched — still exactly what it always was (AES-GCM under
   state.cryptoKey, the thing restore-from-nothing needs to stay
   decryptable by passphrase alone) — this adds a SECOND layer around it,
   keyed by a fresh X25519 ephemeral-to-ephemeral DH generated per
   exchange and never written to disk. Recording the wrapped wire bytes
   and later learning the passphrase does not recover them — the
   ephemeral private keys are gone the moment they expire.

   Sequencing: whoever SENDS a restore_ack (sendRestoreAckPing, or the
   reply built in handleRestoreRequest) attaches a fresh ephemeral public
   key as `ek` and holds the matching private key here, keyed by the
   ack's addressee — when the addressee's specific device is already
   known (attachRestoreEk's endpointId param), keyed by that device too,
   not just the bare identity. Whoever RECEIVES that ack (handleRestoreAck,
   peer branch) only wraps when the ack's signature VERIFIED — an `ek`
   riding on an unverifiable ack could be a relay's own swapped-in key,
   the same reasoning step 3 already applies to attaching the token — and
   generates its OWN fresh ephemeral to compute the shared secret,
   attaching that ephemeral's public half to the push as its own `ek`.

   THREE independent races were found live against this mechanism, all
   the same underlying shape — a bare `to` broadcasts to every live
   session under an identity, so "one ack" or "one attach" is never
   actually one-to-one once more than one device (or more than one of
   OUR OWN code paths targeting the same identity) is involved — fixed
   incrementally, each fix exposing the next:
     1. Two attaches for the SAME identity racing to overwrite one
        shared slot (two of a contact's devices each independently
        triggering their own restore_req/ack round trip toward us).
        Fixed by keying attaches by device when the device is known.
     2. One ack drawing MULTIPLE independent, individually-valid pushes
        (one per replying device) against what was still only one stored
        ephemeral, consumed — and thus gone — after the first of them.
        Fixed by no longer deleting a slot's entry on a successful match.
     3. The same failure shape as #1, but between our OWN two attach call
        sites (sendRestoreAckPing and handleRestoreRequest) landing on
        the same bare-identity fallback slot when the target device's
        endpoint wasn't yet known to either of them. Fixed by letting a
        slot hold a LIST of live ephemerals rather than exactly one, so
        two attaches to the same slot coexist instead of one clobbering
        the other — the consuming side trial-decrypts every candidate
        currently in the slot (newest first), the same pattern this
        codebase already uses for X4DH wire-key resolution (see
        decryptIncomingMessage): a wrong candidate fails cleanly and
        immediately against AES-GCM's auth tag, so trying a handful
        costs nothing but a few failed decrypts, never a false positive.

   Landing #3's list naively also re-added a version of #2's bug: the
   first version of this trial-decrypt loop still removed whichever
   candidate matched, on the theory that a "used" ephemeral was done.
   It isn't — a single attach's ephemeral is exactly what #2 already
   established can legitimately answer MORE than one incoming push (one
   ack broadcasting to N devices, each pairing our one stored priv with
   their OWN distinct ephemeral via ordinary, repeatable X25519 DH) — so
   removing it after the first match reintroduced #2's exact symptom
   one level down: the first of two replies to consume a shared, freshly-
   listed candidate left nothing for the second. A candidate is now
   NEVER removed for having matched — matching costs it nothing. The
   only way anything is ever removed is its own timeout
   (RESTORE_EK_TIMEOUT_MS/BACKUP_EK_TIMEOUT_MS) genuinely elapsing with
   no one having claimed it by then.

   Deliberately NOT an X4DH session: a just-wiped device has a brand-new
   deviceId and can't have bootstrapped a real session for this pair yet,
   and this only ever needs to protect the handful of exchanges one ack
   can legitimately draw, not stand up a reusable session. Timeout
   mirrors X4DH_PROPOSAL_TIMEOUT_MS/BACKUP_OFFER_TTL — restore_ack/
   restore_push are already live-only (never durably buffered — see
   protocol.md), so if a push doesn't arrive within this window it isn't
   coming via this round trip at all; the next poll cycle simply
   generates a fresh ack with a fresh ek.
══════════════════════════════════════════ */
const RESTORE_EK_TIMEOUT_MS = 60_000;
// slotKey -> Array<{ priv, timeoutHandle }>. A slot holds every currently
// live ephemeral generated for it, not just the most recent one — see
// this section's header comment for the three races that made a single
// slot-per-key insufficient. pendingEkSlotKey below computes the key
// (identity, or identity+ADDR_SEP+endpointId when a specific device is
// known); attachRestoreEk/attachBackupEk always push via appendPendingEk,
// never overwrite. Entries are read-only from the consuming side's point
// of view — see pendingEkCandidates — and removed only by their own
// timeout, never for having matched a push.
const pendingRestoreEk = new Map();

// Shared by pendingRestoreEk and pendingBackupEk (see that map's own
// comment for why the two maps themselves stay separate) — purely a key-
// shaping helper, no state of its own. Mirrors buildAddress's own
// "compound when a unit is known, bare otherwise" shape, reusing ADDR_SEP
// so a slot key reads the same way a wire "id::endpointId" address does.
function pendingEkSlotKey(targetId, endpointId) {
  return endpointId ? `${targetId}${ADDR_SEP}${endpointId}` : targetId;
}

// pendingEkCandidates(map, targetId, endpointId) — every entry currently
// worth trying against an incoming push, newest first, the device-
// specific slot's entries before the bare-identity fallback slot's (only
// meaningful once the responder's own signature has verified — see each
// call site). Read-only in the fullest sense: it never removes anything,
// and neither does a caller that successfully decrypts against one of
// these candidates — see this section's header comment for why a match
// must not consume the entry. The only removal path is a candidate's own
// timeout (appendPendingEk's setTimeout), completely independent of
// whether, or how many times, it was ever successfully used first.
function pendingEkCandidates(map, targetId, endpointId) {
  const specificKey = endpointId ? pendingEkSlotKey(targetId, endpointId) : null;
  const specific    = specificKey ? (map.get(specificKey) || []) : [];
  const bare        = map.get(targetId) || [];
  // Safety net: every OTHER slot held for this identity (other devices'
  // endpoints). Replies are now addressed one-to-one (replyAddress), so a
  // push normally lands in exactly its own slot — but the bare-addressed
  // bootstrap ping still draws replies from any of a peer's devices, and a
  // slot mismatch must never cost a valid push. Trial decryption against an
  // extra candidate or two is free: AES-GCM fails a wrong key cleanly, never
  // a false positive.
  const prefix = targetId + ADDR_SEP;
  const others = [];
  for (const [key, list] of map) {
    if (key === specificKey || !key.startsWith(prefix)) continue;
    others.push(...[...list].reverse());
  }
  return [...[...specific].reverse(), ...[...bare].reverse(), ...others];
}

// appendPendingEk(map, key, targetId, endpointId, timeoutMs, label) —
// shared by attachRestoreEk/attachBackupEk: push a fresh candidate onto
// whichever slot `key` names, scheduling its own independent expiry.
// Never touches any OTHER candidate already sitting in that slot or any
// other slot. Returns the fresh ephemeral's public half for the caller
// to attach to its outgoing packet.
function appendPendingEk(map, key, targetId, endpointId, timeoutMs, label) {
  const { priv, pub } = generateX25519Ephemeral();
  const entry = { priv };
  entry.timeoutHandle = setTimeout(() => {
    const list = map.get(key);
    if (!list) return;
    const idx = list.indexOf(entry);
    if (idx === -1) return;
    list.splice(idx, 1);
    if (list.length === 0) map.delete(key);
    mlog.debug(`${label} ephemeral expired  id=${pid(targetId, endpointId ? { endpointId } : {})}`);
  }, timeoutMs);
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(entry);
  return pub;
}

// endpointId (optional): the specific device we expect to answer with a
// push, when already known (handleRestoreRequest has plain.deviceId from
// the decrypted request and can resolve its endpoint via knownDevices;
// sendRestoreAckPing's broadcast ping has no device to name at all, since
// sig:seen only ever identifies the identity, never a device — it keeps
// using the bare-identity slot).
function attachRestoreEk(obj, targetId, endpointId) {
  const key = pendingEkSlotKey(targetId, endpointId);
  const pub = appendPendingEk(pendingRestoreEk, key, targetId, endpointId, RESTORE_EK_TIMEOUT_MS, "RESTORE_EK");
  obj.ek = b64e(pub);
}
// Same one-shot-ephemeral shape as attachRestoreEk/pendingRestoreEk just
// above, for the contact BACKUP handshake instead of restore. Kept as a
// genuinely separate map/constant rather than sharing pendingRestoreEk —
// a contact could plausibly be mid-restore and mid-backup-exchange at the
// same time, and the two flows have no reason to be able to clobber each
// other's pending ephemeral. backup_offer's `from` is compound already,
// so handleBackupOffer always has an endpointId to pass.
const BACKUP_EK_TIMEOUT_MS = 60_000;   // same "live-only, self-healing" reasoning as RESTORE_EK_TIMEOUT_MS — backup_offer/accept/push are never durably buffered either
const pendingBackupEk = new Map();     // slotKey (see pendingEkSlotKey) -> Array<{ priv, timeoutHandle }>

function attachBackupEk(obj, targetId, endpointId) {
  const key = pendingEkSlotKey(targetId, endpointId);
  const pub = appendPendingEk(pendingBackupEk, key, targetId, endpointId, BACKUP_EK_TIMEOUT_MS, "BACKUP_EK");
  obj.ek = b64e(pub);
}
/* ══════════════════════════════════════════
   RESTORE_REQ — mandatory signature, unlike the handshake pair above
   restore_req is fundamentally different from backup_offer/restore_ack/
   restore_push: it can ONLY ever be successfully processed by a recipient
   who already has the sender as a mutual contact — decrypting it requires
   contact.encKey, and handleRestoreRequest returns immediately if that
   contact doesn't exist (see its own comment on why: the old symmetric-
   key scheme let ANY sender decrypt-with-our-own-key; real ECDH closed
   that, on purpose). A contact's signPublicKey is populated the instant
   they're added — straight from the shareable address, no prior message
   exchange needed — so by the time this handler would reach a signature
   check, verification is ALWAYS possible. No fresh-client leniency is
   warranted here the way it is for the other three; missing or invalid
   is simply dropped, same tier as app:migrate/call:*.
══════════════════════════════════════════ */
function signRestorePacket(obj) {
  const { type, from, to, ts, blob } = obj;
  return signBlob({ type, from, to, ts, blob: blob || null });
}
function verifyRestorePacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  const { type, from, to, ts, blob } = obj;
  return verifyBlob({ type, from, to, ts, blob: blob || null }, obj.sig, contactSignPublicKey);
}

const pendingRestoreRequest = new Set();

// Shared by sig:seen's three bootstrap-ping call sites below (self, known
// contact, and — deliberately — a completely unknown id too, in case a
// fresh device with no local data at all happens to be talking to a
// stranger who was actually a contact on a prior device). Same soft
// verification stance as the rest of this handshake pair: signed
// unconditionally, verified only when the recipient already has us on
// file.
const lastRestoreAckPingSent = {};
const RESTORE_ACK_PING_COOLDOWN = 60_000; // much shorter than RESTORE_COOLDOWN — this is just "don't spam," not "don't restore"

function canSendRestoreAckPing(id) {
  const last = lastRestoreAckPingSent[id];
  return !last || (Date.now() - last) > RESTORE_ACK_PING_COOLDOWN;
}

function sendRestoreAckPing(toId) {
  if (!canSendRestoreAckPing(toId)) return;
  lastRestoreAckPingSent[toId] = Date.now();
  const ts  = Date.now();
  const obj = { type: "sync:restore_ack", from: buildAddress(state.publicId, state.endpointId), to: toId, ts };
  attachRestoreEk(obj, toId);
  obj.sig = signHandshakePacket(obj);
  sendSignal(obj);
}

// Cross-relay bootstrap trigger. sig:seen is the ONLY thing that normally
// makes a fresh device say hi (sendRestoreAckPing), and sig:seen is relay-
// local: a holder living on ANOTHER relay announces to its own relay, which
// has never heard of us, so no sig:seen ever reaches us. What does reach us
// is the holder's OUTBOUND connection to our relay, which delivers its
// restore_req / backup_offer straight to this socket (the holder's relay
// conn registers there under its own id). Seeing an unknown sender arrive
// that way while we're fresh is the same fact sig:seen would have told us,
// so it gets the same answer: the ping, which is what draws the token and
// the wrapped restore_push.
//
// Gated on sessionFresh (a device that already has contacts waits for the
// normal poll/restore cadence instead — and cannot be made to emit pings by
// strangers) and on the sender not being ourselves. Called from two sites
// because either packet can be the one that arrives (restore_req is skipped
// by the holder's own cooldown, backup_offer is not); sendRestoreAckPing's
// own 60s per-id cooldown makes the second call a no-op.
function pingRestoreIfFreshStranger(fromId, via) {
  if (!sessionFresh || !fromId || fromId === state.publicId || state.contacts[fromId]) return;
  if (!canSendRestoreAckPing(fromId)) return;
  sendRestoreAckPing(fromId);
  mlog.info(`→ RESTORE_ACK  to   ${pid(fromId)} — fresh, unknown sender reached us directly (${via}) — asking for peer backup`);
}

async function sendRestoreRequest(id) {
  const contact = state.contacts[id];
  if (!contact || contact.blocked) return;
  if (pendingRestoreRequest.has(id)) {
    mlog.debug(`RESTORE_REQ already pending  to ${pid(id)}`);
    return;
  }
  if (!canSendRestoreRequest(id)) {
    mlog.debug(`RESTORE_REQ skipped cooldown  to ${pid(id)}`);
    return;
  }
  pendingRestoreRequest.add(id);
  const blob = await encryptObject(contact.encKey, {
    publicId_A:    state.publicId,
    publicId_B:    id,
    wss:           state.contacts[state.publicId]?.lastRelay || null,
    signPublicKey: rawToBase64(state.contacts[state.publicId]?.signPublicKey),
	deviceId:      state.deviceId,
  });
  const token = state.peerTokens[id] || null;
  const ts = Date.now();
  const reqObj = { type: "sync:restore_req", from: state.publicId, to: id, blob, ts, ...(token ? { token } : {}) };
  reqObj.sig = signRestorePacket(reqObj);
  const viaRelay = sendToRelay(id, reqObj, true);
  if (!viaRelay) sendSignal(reqObj);
  mlog.info(`→ RESTORE_REQ  to   ${pid(id)}${token ? "  +token" : ""}  via=${viaRelay ? "relay" : "signal(fallback)"}`);  
 
}

/* ── RELAY-HINT TIMESTAMPS ──
   updateRelay (meshchat-lib.js) adopts a relay only when its ts is newer
   than contact.lastRelaySeen, and then PINS lastRelaySeen to that ts. The
   ts that reaches it is chosen by the sender (a message's plain.ts, a
   migrate notice's plain.ts) or, for a replayed restore_req, by whoever
   replays it — and the receiver's own clock plays no part. A hint stamped
   in the future therefore wins once and then outranks every genuine
   later notice (a real MIGRATE would be "not newer, ignored") until the
   real clock catches up. A sender with a fast clock does this by
   accident; a hostile one can do it deliberately.
   Clamping to the receiver's now closes that without touching the
   ordering rule itself: a hint can still never be older than what we
   hold, it just can't claim to be from the future.
   Non-numeric / missing ts deliberately passes through as NaN rather than
   being defaulted to now — updateRelay treats NaN as 0 and ignores it, so
   a notice with no usable timestamp can't manufacture freshness for
   itself. */
function clampRelayTs(ts, now = Date.now()) {
  return Math.min(ts, now);
}

/* ══════════════════════════════════════════
   MESSAGE IDS AND TIMESTAMPS — receive-side hygiene (0.6.2)
   A conversation's messages are keyed by `id` alone (mergeMessages), and a
   same-id collision is resolved by `ts` — both chosen by whoever sent the
   packet. So a contact could (a) reuse the id of a message already in the
   conversation — ours included — and replace it, (b) compute our reaction
   id (deriveReactionId is a hash of public values) and overwrite our
   reaction, (c) stamp a future ts so that copy outranks every genuine later
   one, and (d) overwrite the audio/image/packet cache entry for a message
   id BEFORE any merge-level rule could object. Everything here runs before
   the receive path touches any of that:
     - ids must be well-formed (uuid / base64url, <= 64 chars);
     - a message may reuse an id on file only as a REACTION from the same
       sender (the one deliberate collide-and-replace case); anything else
       is dropped — another sender's id, a different type, changed content;
     - a reaction's id must be exactly deriveReactionId(its sender, its
       target), so it can only ever occupy its own sender's slot for that
       target;
     - ts is clamped to our clock + MSG_TS_SKEW_MS. The clamp is on OUR clock
       (same idea as clampRelayTs) — a sender can't claim to be from the
       future, only a little ahead to absorb ordinary clock skew.
   Immutable-content messages keep their FIRST copy: a redelivery (targeted
   copy + broadcast copy, buffer flush after a reconnect) is a harmless
   duplicate and is dropped before it can bump unread or re-ack. */
const MSG_ID_RE      = /^[A-Za-z0-9_-]{1,64}$/;
const MSG_TS_SKEW_MS = 5 * 60 * 1000;

function isWellFormedMsgId(id) { return typeof id === "string" && MSG_ID_RE.test(id); }

// Missing / non-numeric / non-positive ts becomes "now" (the receive path's
// old `plain.ts || Date.now()` default); anything else is capped at now + skew.
function clampMsgTs(ts, now = Date.now()) {
  return (Number.isFinite(ts) && ts > 0) ? Math.min(ts, now + MSG_TS_SKEW_MS) : now;
}

async function reactionIdMatches(senderId, id, targetId) {
  if (!isWellFormedMsgId(id) || !isWellFormedMsgId(targetId)) return false;
  return id === await deriveReactionId(senderId, targetId);
}

// null = nothing in the way, let it through. Otherwise { reason, loud }:
// the incoming message must be dropped; loud=false marks the benign case
// (an exact redelivery) so it logs at debug instead of warn.
function incomingIdConflict(contact, msgObj) {
  const existing = (contact.messages || []).find(x => x.id === msgObj.id);
  if (!existing) return null;
  if (existing.from !== msgObj.from) return { reason: "id belongs to a message from the other party", loud: true };
  const eType = existing.type || "text", nType = msgObj.type || "text";
  if (eType !== nType) return { reason: `id belongs to an existing ${eType} message`, loud: true };
  if (nType === "reaction") return null;   // same sender, same type: a newer ts replaces — the one intended collision
  const same = (existing.text ?? null) === (msgObj.text ?? null) && (existing.mimeType ?? null) === (msgObj.mimeType ?? null);
  if (same && existing.valid === false && msgObj.valid) return null;   // identical copy, now verified: let it upgrade the unverified one
  return same ? { reason: "duplicate of a message already on file", loud: false }
              : { reason: "id reused with different content (messages are immutable)", loud: true };
}

async function handleRestoreRequest(msg) {
  if (!msg.from || !msg.blob || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact) {
    // Under the old symmetric-by-address scheme, ANY sender could produce
    // a blob decryptable with our own key — no need to have added them
    // back. That was exactly the bug this whole pass fixed. With real
    // ECDH, decrypting genuinely requires their X25519 public key on
    // file, i.e. we must already have them as a contact. sendRestoreRequest
    // is only ever invoked for ids already in state.contacts on the
    // sending side, so this isn't a new practical limitation — just
    // enforced by the crypto now instead of a policy check after decrypt.
    //
    // The request itself still can't be served — but when we're fresh, its
    // arrival is the cross-relay equivalent of sig:seen (see
    // pingRestoreIfFreshStranger), so answer with the bootstrap ping.
    pingRestoreIfFreshStranger(msg.from, "restore_req");
    mlog.warn(`← RESTORE_REQ  from ${pid(msg.from)} — unknown contact, can't decrypt, dropped`);
    return;
  }
  if (!verifyRestorePacket(msg, contact.signPublicKey)) {
    mlog.warn(`← RESTORE_REQ  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  let plain;
  try {
    plain = await decryptObject(contact.encKey, msg.blob);
// ID_A mismatch
if (plain.publicId_A !== msg.from) {
  mlog.warn(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — ID_A mismatch, dropped`);
  return;
}
if (plain.publicId_B !== state.publicId) {
  mlog.warn(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — ID_B mismatch, dropped`);
  return;
}
  } catch(e) {
    mlog.warn(`← RESTORE_REQ  from ${pid(msg.from)} — decrypt failed, dropped`);
    return;
  }

// blocked
if (contact.blocked) {
  mlog.info(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — blocked, ignored`);
  return;
}
  
  if (plain.deviceId) recordKnownDevice(msg.from, plain.deviceId);

  if (!canServeRestoreRequest(msg.from, plain.deviceId)) {
    mlog.info(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — cooldown, no ack`);
    return;
  }

  const fresh = Object.keys(state.contacts).length <= 1;

  // Token check. A token only counts if it is BOUND to this sender: the key
  // inside it (issued by us, sealed under our own backup key) must derive
  // to msg.from. Previously any token we'd ever issued was accepted from
  // whoever presented the bytes, and a token that failed to open aborted
  // the whole request — which, combined with the unsigned token_resp,
  // let a planted junk token silently kill a contact's restore path.
  // Now a bad/mismatched token is simply "no token": a known contact still
  // falls through to the ack below (the request itself is already
  // signature-verified and ECDH-decrypted, which is what actually
  // authenticates them), and only the `fresh` branch still needs a valid one.
  let tokenOk = false;
  if (msg.token) {
    try {
      const tokenPlain = await decryptObject(state.cryptoKey, msg.token);
      const boundId    = await tokenBoundId(tokenPlain);
      if (boundId !== msg.from) throw new Error("token was not issued for this sender");
      tokenOk = true;
      mlog.info(`← RESTORE_REQ  from ${pid(msg.from)} — token valid ✓ (bound)`);
    } catch(e) {
      mlog.warn(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — token ignored (${e.message})`);
    }
  }

  if (tokenOk) {
    // update contact with wss and signPublicKey from blob if we know them
    // (unchanged from before this pass — deliberately not touched here)
    if (state.contacts[msg.from]) {
      // Stamped with the request's own SIGNED ts (verifyRestorePacket covers
      // it), not Date.now(). restore_req is live-only but never freshness-
      // checked, so a malicious relay can replay an old genuine request at
      // any later time; stamping "now" turned that replay into a fresh,
      // validly-timestamped relay hint that outranks the contact's real
      // newer migrate. The signed ts means a replay carries its ORIGINAL
      // age, so updateRelay's newer-than guard rejects it. Clamped so a
      // sender-chosen future ts can't pin lastRelaySeen either.
      if (plain.wss) updateRelay(state.contacts[msg.from], plain.wss, clampRelayTs(msg.ts));
      if (plain.signPublicKey) {
        state.contacts[msg.from].signPublicKey = base64ToRaw(plain.signPublicKey);
      }
    }
  } else if (fresh) {
    // fresh client, no valid token
    mlog.info(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — fresh client, no valid token, ignored`);
    return;
  }
  // else: no token, not fresh — an already-known contact re-requesting
  // without a token. Nothing further to validate; falls through to the
  // ack below same as the token-valid path does.

  // send ack — cross domain if we have their wss
  const ackTs  = Date.now();
  // plain.deviceId names exactly which of msg.from's devices sent THIS
  // request. restore_req itself carries no endpoint, but if we already know
  // one for that device from earlier traffic, answer that device ONLY — the
  // ack's ephemeral slot is keyed by that same endpoint (attachRestoreEk
  // below), so ack addressing and slot keying now agree. Before this, the
  // ack went to the bare identity: a sibling device also received it and
  // pushed a perfectly valid wrapped reply that found no slot at its own
  // endpoint ("wrap present but no pending ephemeral"). Endpoint unknown
  // -> bare ack + bare slot, as before.
  const knownDeviceEndpoint = plain.deviceId ? state.knownDevices[msg.from]?.[plain.deviceId]?.endpointId : null;
  const ackObj = { type: "sync:restore_ack", from: buildAddress(state.publicId, state.endpointId), to: knownDeviceEndpoint ? buildAddress(msg.from, knownDeviceEndpoint) : msg.from, ts: ackTs };
  // plain.deviceId names exactly which of msg.from's devices sent THIS
  // request — restore_req itself carries no endpoint (see protocol.md),
  // but if we already know one for that device from earlier traffic
  // (recordKnownDevice above only just recorded deviceId, not endpoint),
  // scope this ack's ephemeral to that specific device rather than the
  // bare identity. Two devices of the same contact requesting at once
  // then get their own slot each, instead of racing to overwrite one
  // shared per-identity ephemeral (see attachRestoreEk's own comment).
  attachRestoreEk(ackObj, msg.from, knownDeviceEndpoint);
  ackObj.sig = signHandshakePacket(ackObj);
  const senderWss = plain.wss || state.contacts[msg.from]?.lastRelay || null;
  let ackSent = false;
  if (senderWss) {
    const entry = getOrOpenRelayConn(senderWss, true);
    if (entry) {
      const raw = JSON.stringify(ackObj);
      if (entry.ready && entry.ws?.readyState === WebSocket.OPEN) {
        entry.ws.send(raw); ackSent = true;
      } else if (!entry.ready) {
        entry.queue.push(raw); ackSent = true;
      }
    }
  }
  if (!ackSent) sendSignal(ackObj);
  markRestoreRequestServed(msg.from, plain.deviceId);
  mlog.info(`← RESTORE_REQ  from ${pid(msg.from, plain.deviceId ? { deviceId: plain.deviceId } : {})} — ack sent  via=${ackSent ? "relay(" + senderWss + ")" : "signal(fallback)"}`);
}

async function handleRestoreAck(msg) {
  if (!msg.from || !msg.to) return;
  if (!isAddressedToMe(msg.to)) return;
  const { id: fromId, endpoint: fromEndpoint } = parseAddress(msg.from);
  if (!fromId) return;
  markOnline(fromId);

  // Same soft stance as backup_offer/accept/push: this ack is reachable
  // from a non-mutual/unknown sender too (sig:seen's fresh-device
  // bootstrap ping, see sendRestoreAckPing), so verification is only ever
  // possible once we already have the sender as a contact. Drop only on
  // an ACTIVE failure; unverifiable proceeds exactly as this has always
  // worked. deviceId is deliberately no longer read from an outer field
  // here at all (see the compound-from note on the send side) — there is
  // no safe way to learn it on this specific path, so it simply isn't
  // learned here; recordKnownDevice still gets fed via every other path
  // that DOES have a safe channel for it (app:message, self-sync).
  const contact    = state.contacts[fromId];
  const verifiable = !!(msg.sig && contact?.signPublicKey);
  const verified   = verifiable && verifyHandshakePacket(msg, contact.signPublicKey);
  // Known sender => must verify (see handshakeSigProblem). Without this a
  // relay could strip sig+ek from a contact's ack and have us send their
  // backup unwrapped. Dropped before the dedup stamp (stamped on every call).
  const sigProblem = handshakeSigProblem(msg, contact?.signPublicKey, verified);
  if (sigProblem) {
    mlog.warn(`← RESTORE_ACK  from ${pid(fromId)} — ${sigProblem}, dropped`);
    return;
  }
  // Endpoint-aware once verified, same reasoning as the backup handshake
  // pair's dedup keys above — a second of the sender's own devices acking
  // within the same few seconds is a genuinely distinct, real ack, not a
  // duplicate of the first.
  const dedupKey = `restore_ack:${fromId}${verified && fromEndpoint ? ":" + fromEndpoint : ""}`;
  if (isDuplicateInbound(dedupKey)) {
    mlog.debug(`← RESTORE_ACK  from ${pid(fromId, verified ? { endpointId: fromEndpoint } : {})} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }
  const fromDisp = pid(fromId, verified ? { endpointId: fromEndpoint } : {});

  if (fromId === state.publicId) {
    // Self restore_push carries serialiseContacts() — FULL message history,
    // unlike the contact-path push below (contacts only). It is therefore the
    // most valuable thing in this handshake family to keep off the wire in a
    // form a recorded capture + later passphrase leak could open. Same one-shot
    // ephemeral wrap as the peer branch: the ping we receive (sendRestoreAckPing)
    // already attached an `ek` and the asking device already holds the matching
    // private half in pendingRestoreEk — this branch just never used it before.
    //
    // Self-specific: this branch REQUIRES `verified` (enforced just below). The ack
    // must be signed by a device of OUR OWN identity, and our self contact always
    // carries signPublicKey (derived at login, even on a freshly wiped device), so
    // the "unverifiable fresh sender" case that forces the peer branch to be
    // lenient does not exist for self — every real sibling signs. The check above
    // only drops an ack whose signature is PRESENT and WRONG; an ack with no
    // signature at all is merely "not verifiable" and used to fall through to here,
    // so anyone able to inject a packet with from=<our id> and no sig (a relay, or
    // a client that dialled it) could make us push our FULL store — unwrapped,
    // under the passphrase-derived key only, addressed to a bare self address.
    // `ek` is inside the signed set, so once verified a relay cannot strip or swap
    // it without the check failing.
    //
    // Wrap failure (malformed ek) falls back to the plain backup-key blob, same as
    // the peer branch — the asking device still needs its data.
    if (!verified) {
      mlog.warn(`← RESTORE_ACK  from self  ${fromDisp} — unsigned, dropped (a self restore_ack must be signed)`);
      return;
    }
    const pushTs    = Date.now();
    const freshBlob = await encryptObject(state.cryptoKey, serialiseContacts());
    let outBlob = freshBlob, ek = null;
    if (verified && msg.ek) {
      try {
        const theirEk = toBytes(msg.ek, 32);
        const { priv, pub } = generateX25519Ephemeral();
        const shared  = x25519.getSharedSecret(priv, theirEk);
        const wrapKey = await deriveEphemeralWrapKey(shared);
        outBlob = await encryptObject(wrapKey, freshBlob);
        ek = b64e(pub);
      } catch(e) {
        mlog.warn(`RESTORE_PUSH   wrap failed for self ${fromDisp}, sending unwrapped: ${e.message}`);
        outBlob = freshBlob; ek = null;
      }
    }
    const pushObj   = { type: "sync:restore_push", from: buildAddress(state.publicId, state.endpointId), to: replyAddress(fromId, fromEndpoint, verified), blob: outBlob, ts: pushTs };
    if (ek) pushObj.ek = ek;   // must be set BEFORE signing — signHandshakePacket includes ek in the signed set when present
    pushObj.sig = signHandshakePacket(pushObj);
    sendSignal(pushObj);
    mlog.info(`← RESTORE_ACK  from self  ${fromDisp} — sending fresh data${ek ? "  +wrap" : ""}`);
    return;
  }

  const backup = state.peerBackups[fromId];
  if (!backup) {
    mlog.info(`← RESTORE_ACK  from ${fromDisp} — no backup stored, nothing sent`);
    return;
  }
  // Wrap (step 4). Only when the ack's signature VERIFIED and it carried an
  // ephemeral — see the pendingRestoreEk section above for why both sides
  // of that gate matter. Wrap failure (malformed ek, etc.) falls back to
  // sending the backup unwrapped rather than dropping it silently — the
  // recipient still needs their data, and an unwrapped push is exactly
  // today's behavior, not a downgrade below anything that currently works.
  let outBlob = backup, ek = null;
  if (verified && msg.ek) {
    try {
      const theirEk = toBytes(msg.ek, 32);
      const { priv, pub } = generateX25519Ephemeral();
      const shared  = x25519.getSharedSecret(priv, theirEk);
      const wrapKey = await deriveEphemeralWrapKey(shared);
      outBlob = await encryptObject(wrapKey, backup);
      ek = b64e(pub);
    } catch(e) {
      mlog.warn(`RESTORE_PUSH   wrap failed for ${fromDisp}, sending unwrapped: ${e.message}`);
      outBlob = backup; ek = null;
    }
  }
  // Token attach (step 3). Only when the ack's signature VERIFIED: the token
  // is a sealed record only the ack sender can open, so it's only worth
  // handing to someone we've just confirmed is that identity — never to an
  // unsigned/unverifiable ack. It rides as an outer field and is
  // deliberately NOT part of signHandshakePacket's signed set: adding it
  // there would make older clients that already know this sender compute a
  // different signature and drop the push. Stripping it in transit only
  // downgrades the receiver to today's unverified path; it can't forge one
  // (the receiver binds the token's key to `from` and verifies the push
  // signature with it — see handleRestorePush).
  const token = verified ? state.peerTokens[fromId] : null;
  mlog.info(`← RESTORE_ACK  from ${fromDisp} — sending restore_push${token ? "  +token" : ""}${ek ? "  +wrap" : ""}`);
  const pushTs  = Date.now();
  const pushObj = { type: "sync:restore_push", from: buildAddress(state.publicId, state.endpointId), to: replyAddress(fromId, fromEndpoint, verified), blob: outBlob, ts: pushTs };
  if (ek) pushObj.ek = ek;
  pushObj.sig = signHandshakePacket(pushObj);
  if (token) pushObj.token = token;
  sendSignal(pushObj);
}

async function handleRestorePush(msg) {
  if (!msg.from || !msg.blob || !isAddressedToMe(msg.to)) return;
  const { id: fromId, endpoint: fromEndpoint } = parseAddress(msg.from);
  if (!fromId) return;
  markOnline(fromId);

  // Verify BEFORE the cooldown check (reordered — used to run after).
  // The cooldown below is endpoint-keyed once verified (see
  // canAcceptRestorePush), and fromEndpoint isn't safe to key anything on
  // until the signature backing it actually checks out. Same soft stance
  // as the rest of this handshake: unverifiable (no sig, or sender not
  // yet a contact) proceeds exactly as this has always worked; only an
  // ACTIVE verification failure is dropped.
  const contact = state.contacts[fromId];
  // Token path (step 3): a device that has lost its contacts can't verify
  // this push — it has no signPublicKey for the sender. If the holder
  // attached the token WE issued for them, opening it (passphrase key only)
  // gives us that key: the sender's shareableKey, sealed by us earlier. The
  // key must derive to `from` (tokenBoundId) or the token is ignored, and the
  // push signature is then verified with the key from the token. When we
  // already know the sender we keep using the contact's key as before —
  // the token adds nothing there.
  let verifyKey = contact?.signPublicKey || null;
  let viaToken  = false;
  if (!verifyKey && msg.token) {
    try {
      const tokenPlain = await decryptObject(state.cryptoKey, msg.token);
      const boundId    = await tokenBoundId(tokenPlain);
      if (boundId !== fromId) throw new Error("token was not issued for this sender");
      verifyKey = base64ToRaw(tokenPlain.shareableKey.split(".")[1]);
      viaToken  = true;
    } catch(e) {
      mlog.warn(`← RESTORE_PUSH from ${pid(fromId)} — token ignored (${e.message})`);
    }
  }
  const verifiable = !!(msg.sig && verifyKey);
  const verified   = verifiable && verifyHandshakePacket(msg, verifyKey);
  // Any key we hold for the sender (contact record OR the opened token) makes
  // the signature mandatory — see handshakeSigProblem. Holders always sign
  // their restore_push (the token rides outside the signed set), so an
  // unsigned push with a bound token is a stripped one, not a legacy one.
  const sigProblem = handshakeSigProblem(msg, verifyKey, verified);
  if (sigProblem) {
    mlog.warn(`← RESTORE_PUSH from ${pid(fromId)} — ${sigProblem}${viaToken ? " (via token)" : ""}, dropped`);
    return;
  }
  const fromDisp = pid(fromId, verified ? { endpointId: fromEndpoint } : {});
  // Only trust the endpoint suffix for cooldown-keying once signed+verified
  // — an unverified sender collapses to the identity-level fallback, same
  // tier canServeRestoreRequest/canAcceptRestorePush apply elsewhere.
  const cooldownEndpoint = verified ? fromEndpoint : null;

  // Dedup first, before the (much longer) accept-cooldown gate — cheapest,
  // most content-independent check goes first, same ordering principle
  // backup_offer's original dedup already established. Reuses
  // cooldownEndpoint rather than computing a separate key.
  const dedupKey = `restore_push:${fromId}${cooldownEndpoint ? ":" + cooldownEndpoint : ""}${ekDedupTag(msg.ek)}`;
  if (isDuplicateInbound(dedupKey)) {
    mlog.debug(`← RESTORE_PUSH from ${fromDisp} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
    return;
  }

  if (!canAcceptRestorePush(fromId, cooldownEndpoint)) {
    mlog.info(`← RESTORE_PUSH from ${fromDisp} — cooldown, ignored`);
    return;
  }

  try {
    // Unwrap (step 4), before the inner passphrase-key decrypt. `ek`
    // present means the sender wrapped the backup under a one-shot
    // ephemeral DH — see the pendingRestoreEk section above. A pending
    // entry only exists if WE sent them an ack with our own ephemeral
    // (sendRestoreAckPing / handleRestoreRequest's reply ack); anything
    // else (no entry, or the unwrap itself failing) is dropped outright
    // rather than falling through to the inner decrypt with the still-
    // wrapped ciphertext, which would just fail there anyway with a less
    // specific log line.
    let innerBlob = msg.blob;
    const viaWrap = !!msg.ek;
    if (viaWrap) {
      // Trial-decrypt against every live candidate for this slot (device-
      // specific ones first, reusing cooldownEndpoint — already verified-
      // gated above — then the bare-identity fallback ones) — see this
      // map's own header comment for why a single stored ephemeral isn't
      // enough: one ack broadcasts to every live session under an
      // identity, so more than one of a contact's devices can legitimately
      // answer it, each with its own fresh ephemeral. AES-GCM's auth tag
      // fails a wrong candidate cleanly, so this costs at most a handful
      // of failed attempts, never a false positive. A successful match is
      // deliberately NOT removed here — see the header comment's note on
      // why a matched candidate must stay usable for whatever OTHER reply
      // is still in flight to the same broadcast ack.
      const candidates = pendingEkCandidates(pendingRestoreEk, fromId, cooldownEndpoint);
      if (!candidates.length) {
        mlog.warn(`← RESTORE_PUSH from ${fromDisp} — wrap present but no pending ephemeral for ${pid(fromId)}, dropped`);
        return;
      }
      const theirEk = tryBytes(msg.ek, 32);
      if (!theirEk) {
        mlog.warn(`\u2190 RESTORE_PUSH from ${fromDisp} \u2014 wrap key malformed, dropped`);
        return;
      }
      let matched = false;
      for (const candidate of candidates) {
        try {
          const shared  = x25519.getSharedSecret(candidate.priv, theirEk);
          const wrapKey = await deriveEphemeralWrapKey(shared);
          innerBlob = await decryptObject(wrapKey, msg.blob);
          matched = true;
          break;
        } catch(e) { /* wrong candidate — try the next one */ }
      }
      if (!matched) {
        mlog.warn(`← RESTORE_PUSH from ${fromDisp} — unwrap failed against ${candidates.length} candidate(s), dropped`);
        return;
      }
    }
    const plain = await decryptObject(state.cryptoKey, innerBlob);
    if (typeof plain !== "object" || Array.isArray(plain)) {
      mlog.warn(`← RESTORE_PUSH from ${fromDisp} — bad structure, dropped`);
      return;
    }
    const restored      = await deserialiseContacts(plain);
    const prevSelfRelay = state.contacts[state.publicId]?.lastRelay;
    let added = 0, msgsMerged = 0;
    for (const [id, contact] of Object.entries(restored)) {
      if (!state.contacts[id]) {
        state.contacts[id] = contact;
        state.contacts[id].lastRelaySeen = 0;
        added++;
      }
      else {
        mergeContactMeta(state.contacts[id], contact);
        const before = state.contacts[id].messages.length;
        state.contacts[id].messages = mergeMessages(state.contacts[id].messages, contact.messages);
        reconcileDeliveryStatus(state.contacts[id]);
        reconcileMissingDevices(state.contacts[id]);
        msgsMerged += state.contacts[id].messages.length - before;
      }
    }
    markRestorePushAccepted(fromId, cooldownEndpoint);
    markRestoreRequestFulfilled(fromId);
    sessionFresh = false;
    await saveContacts();
    renderContactList();
	if (state.currentChat) renderMessages();
    mlog.info(`← RESTORE_PUSH from ${fromDisp} — +${added} contacts  +${msgsMerged} msgs  sig:${verified ? (viaToken ? "✓ (via token)" : "✓") : "·"}${viaWrap ? "  +wrap" : ""}`);
    setSyncStatus("restored from network ✓");
    if (state.contacts[state.publicId]?.lastRelay !== prevSelfRelay) {
      mlog.info(`RESTORE_PUSH   self relay changed via other device — rebooting signal`);
      rebootSignal();
    }
  } catch(e) {
    mlog.warn(`← RESTORE_PUSH from ${fromDisp} — decrypt failed, dropped`);
  }
}

/* ══════════════════════════════════════════
   MSG EXCHANGE (manual SYNC button)
══════════════════════════════════════════ */
/* SIGN-ONLY packet — no pairwise-key blob, no AAD. Wire shape:
     { type:"app:sync", from, to, syncId, reply, ek, wrapped?, sig }
   and the signature covers every one of those fields (type/from/to
   included — same convention as session:propose/ack, see signX4DHPacket).
   Nothing in it needs a second encryption layer:
     - the only secret is the message batch, and that is already wrapped
       under an ephemeral-to-ephemeral key (below) — `wrapped`;
     - `ek` is a PUBLIC key, `syncId` is a random nonce, `reply` is a flag
       whose value the relay can already infer from direction and size.
   What the pairwise-key layer used to add — authenticity and binding of
   from/to/syncId — the signature gives on its own: it is mandatory on
   receive, the sender must be a known non-blocked contact (verified against
   THEIR signing key), and a relay can neither retype the packet (type is
   signed), redirect it (to is signed) nor reflect it back at its sender
   (isAddressedToMe(msg.to) fails there). Dropping the layer means SYNC no
   longer touches the legacy static-static key at all. Cost: the relay now
   sees syncId, ek and the request/reply flag in the clear — a nonce, a
   one-shot public key and a bit it could already infer, no new content.

   Before 0.5.5 the packet carried `msgs` as plain JSON with no signature at
   all — the relay could read the text and could forge `from` to inject
   messages into any conversation. Signature verification stays MANDATORY.

   SYNC is addressed to the contact (bare `to`, every live session
   answers), not to one device pair, so there is no single X4DH session to
   derive a key against — which is why it never rode X4DH, and now rides no
   static key either.

   syncId ties a reply to the request that caused it. A reply is accepted
   only while a request of OURS to that same contact is still pending
   (SYNC_PENDING_TTL_MS) — no clocks involved, so cross-device skew can't
   matter. A matching reply is deliberately NOT consumed: the request is a
   broadcast, so several of the contact's devices can each legitimately
   answer it, and merging the same batch twice is a no-op anyway.

   Old clients send a `blob` (pairwise-key envelope) or plaintext `msgs`;
   neither verifies against the signed field set below, so both are dropped.
   Hard cutover, same stance as the other recent wire changes — the only
   real consequence is that SYNC between a new and an old client does
   nothing.

   EPHEMERAL WRAP (the messages themselves). The batch never rides under a
   static key — a recorded batch plus a later identity-key compromise would
   expose every message text in it:
     - the REQUEST carries no messages at all, only a fresh X25519 ephemeral
       public key `ek` (inside the signature, so a relay can neither strip
       nor swap it);
     - the REPLY carries its own fresh ephemeral `ek` plus `wrapped` — the
       batch encrypted under HKDF(X25519(replier ephemeral, requester
       ephemeral)). The requester's ephemeral private half lives only in
       pendingSyncs, in memory, until SYNC_PENDING_TTL_MS expires.
   Same one-shot ephemeral-to-ephemeral construction (and the same
   deriveEphemeralWrapKey) as the restore/backup push wraps. `wrapped` is
   inside the signature too, so a relay can't swap one reply's batch for
   another's.
   Consequence: SYNC is one-directional — the side that presses SYNC
   receives the other side's recent messages; it no longer also pushes its
   own. Press it on both sides for a two-way exchange. A request with no
   valid `ek` is dropped (hard cutover, no unwrapped fallback). */
const MAX_SYNC_MSGS        = 50;       // inbound cap per batch — EXCHANGE_COUNT is 10, this is just a sanity ceiling
const SYNC_PENDING_TTL_MS  = 60_000;   // how long a reply to our own request stays acceptable
const SYNC_MAX_ID_LEN      = 64;       // syncId is a uuid; anything longer is junk
const pendingSyncs = new Map();        // syncId -> { contactId, createdAt, ekPriv } — ekPriv is memory-only, same tier as pendingX4DHProposals

const validSyncEk = (ek) => tryBytes(ek, 32) !== null;   // int array (<= 0.6.3) or base64url string

// The exact object that is signed/verified — built in ONE place, with a
// fixed key order, so sender and receiver can't drift apart (JSON.stringify
// is order-sensitive). `wrapped` is always present in it, null on a request,
// so a relay that bolts a `wrapped` onto a signed request invalidates it.
function syncSignedBody(type, from, to, syncId, reply, ek, wrapped) {
  return { type, from, to, syncId, reply, ek, wrapped: wrapped || null };
}
function verifySyncPacket(msg, contactSignPublicKey) {
  if (!msg.sig || !contactSignPublicKey) return false;
  return verifyBlob(syncSignedBody(msg.type, msg.from, msg.to, msg.syncId, msg.reply, msg.ek, msg.wrapped), msg.sig, contactSignPublicKey);
}

// request: { syncId, reply:false, ek }
// reply:   { syncId, reply:true,  ek, wrapped }   (wrapped = encryptObject(ephemeralWrapKey, msgs))
function buildSyncPacket(contact, { syncId, reply, ek, wrapped }) {
  const body = syncSignedBody("app:sync", state.publicId, contact.publicId, syncId, reply, ek, wrapped);
  const obj  = { type: body.type, from: body.from, to: body.to, syncId, reply, ek };
  if (wrapped) obj.wrapped = wrapped;   // absent on the wire for a request; null in the signed body
  obj.sig = signBlob(body);
  return obj;
}

// Whitelisted field copy, never a spread — same discipline as
// handleSelfSync. The batch is signed by the contact, but the contact is
// still only a peer: local-only fields (ackTrusted, status) must never ride
// in from the wire, and a malformed entry must not poison the conversation.
// Messages already on file are skipped rather than merged over: mergeMessages
// resolves a same-id collision by ts with the incoming copy winning a tie, so
// a synced copy of our own message would replace the local object and lose
// its delivery status. Reactions are the exception — same id across states,
// newer ts must win, which mergeMessages already does.
//
// 0.6.2 — the peer's batch is also held to the receive path's id rules (see
// MESSAGE IDS AND TIMESTAMPS): well-formed ids, ts clamped to our clock + skew,
// a reaction's id must be deriveReactionId(its sender, its target), and
// incomingIdConflict decides whether an id already on file may be touched at
// all — checked against the batch built so far as well as the conversation,
// so a batch can't contradict itself either. On top of that: a peer's claim
// about what WE said never replaces anything of ours already on file, reaction
// or not — it can only fill a gap (the restore-after-wipe case this exists for).
// Provenance is the per-message signature's job (see PER-MESSAGE SIGNATURES):
// a signed entry must verify against the key of the party it claims to be from,
// or it is dropped; an UNSIGNED entry claiming from=us is, during the transition
// (SYNC_ACCEPT_UNSIGNED_OWN), accepted as valid:false — the "⚠ unverified" tag.
// An unverified copy of our own message is replaced by an identical, verified
// one if a later sync brings it.
async function sanitizeSyncedMessages(raw, peerId, existing) {
  if (!Array.isArray(raw)) return [];
  const pool = (existing || []).slice();   // conversation + whatever this batch has already contributed
  const now  = Date.now();
  const out  = [];
  for (const m of raw.slice(0, MAX_SYNC_MSGS)) {
    if (!m || !isWellFormedMsgId(m.id) || !Number.isFinite(m.ts)) continue;
    if (m.from !== peerId && m.from !== state.publicId) continue;   // only the two parties of THIS conversation
    const t = m.type || "text";
    const o = { id: m.id, from: m.from, ts: clampMsgTs(m.ts, now), valid: m.valid !== false };
    if (t === "text") {
      if (typeof m.text !== "string") continue;
      o.text = m.text;
    } else if (t === "audio" || t === "image") {
      o.type = t;
      o.mimeType = typeof m.mimeType === "string" ? m.mimeType : null;
    } else if (t === "reaction") {
      if (typeof m.targetId !== "string") continue;
      o.type = "reaction"; o.targetId = m.targetId;
      o.emoji = typeof m.emoji === "string" ? m.emoji : null;
    } else if (t === "system") {
      if (typeof m.text !== "string") continue;
      o.type = "system"; o.kind = typeof m.kind === "string" ? m.kind : null; o.text = m.text;
    } else continue;
    if (typeof m.deviceId === "string") o.deviceId = m.deviceId;
    if (Number.isFinite(m.n)) o.n = m.n;
    if (typeof m.ackDeviceId === "string" && Number.isFinite(m.ackN)) { o.ackDeviceId = m.ackDeviceId; o.ackN = m.ackN; }
    if (typeof m.sig === "string") {
      const who = msgSigSigner(o.from, peerId);
      // verified against the ts as signed; o.ts is the clamped one
      if (!who || !verifyMessageSig({ ...o, ts: m.ts }, m.sig, who.key, who.to)) {
        mlog.warn(`SYNC       dropped a synced message — signature invalid  id=${pid(o.id)}`);
        continue;
      }
      o.valid = true;
      if (o.ts === m.ts) o.sig = m.sig;
    } else if (o.from === state.publicId) {
      if (!SYNC_ACCEPT_UNSIGNED_OWN) {
        mlog.debug(`SYNC       dropped an unsigned message claiming to be ours  id=${pid(o.id)}`);
        continue;
      }
      o.valid = false;   // shown with the usual "⚠ unverified" tag
    }
    if (o.type === "reaction" && !(await reactionIdMatches(o.from, o.id, o.targetId))) {
      mlog.debug(`SYNC       dropped a reaction whose id isn't its sender's slot for the target  id=${pid(o.id)}`);
      continue;
    }
    const onFile = pool.find(x => x.id === o.id);
    // Identical content, same ts, same sender: a verified copy may replace an
    // unverified one (e.g. a restored-unsigned entry of ours, once the signed
    // original turns up). Nothing else about an id already on file changes.
    if (onFile && o.sig && o.type !== "reaction" && onFile.from === o.from && onFile.valid === false && !onFile.sig
        && onFile.ts === o.ts && (onFile.type || "text") === (o.type || "text")
        && (onFile.text ?? null) === (o.text ?? null) && (onFile.mimeType ?? null) === (o.mimeType ?? null)) {
      if (onFile.status) o.status = onFile.status;
      mlog.info(`SYNC       unverified message upgraded by a signed copy  id=${pid(o.id)}`);
      pool[pool.indexOf(onFile)] = o;
      out.push(o);
      continue;
    }
    const ownIdOnFile = o.from === state.publicId && !!onFile;
    const conflict    = incomingIdConflict({ messages: pool }, o);
    if (ownIdOnFile || conflict) {
      if (conflict?.loud) mlog.warn(`SYNC       dropped a synced message — ${conflict.reason}  id=${pid(o.id)}`);
      continue;
    }
    out.push(o);
    pool.push(o);
  }
  return out;
}

async function initiateExchange(contactId) {
  if (!state.online.has(contactId)) {
    setSyncStatus("contact offline");
    mlog.info(`\u2192 SYNC         to   ${pid(contactId)} \u2014 offline, aborted`);
    return;
  }
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked) return;   // no encKey needed any more — the packet is sign-only
  const syncId = crypto.randomUUID();
  const now = Date.now();
  for (const [id, p] of pendingSyncs) if (now - p.createdAt > SYNC_PENDING_TTL_MS) pendingSyncs.delete(id);   // no leak across a long session
  const { priv: ekPriv, pub: ekPub } = generateX25519Ephemeral();
  pendingSyncs.set(syncId, { contactId, createdAt: now, ekPriv });
  // Exact deadline per entry (same reasoning as schedulePendingX4DHExpiry):
  // the lazy sweep above only runs on the NEXT sync, which could leave a
  // private key sitting in memory long after its window closed.
  setTimeout(() => pendingSyncs.delete(syncId), SYNC_PENDING_TTL_MS);
  try {
    sendSignal(buildSyncPacket(contact, { syncId, reply: false, ek: b64e(ekPub) }));
    mlog.info(`\u2192 SYNC         to   ${pid(contactId)}  id=${pid(syncId)}`);
    setSyncStatus("syncing\u2026");
  } catch(e) {
    pendingSyncs.delete(syncId);
    mlog.err(`\u2192 SYNC         to   ${pid(contactId)} \u2014 send failed: ${e.message}`);
    setSyncStatus("sync failed");
  }
}

async function handleMsgExchange(msg) {
  if (!msg.from || !msg.to || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked || msg.from === state.publicId) return;

  // Signature first (cheap, and nothing below is worth doing for a forgery).
  // Mandatory, same tier as app:migrate — a missing or invalid one is dropped,
  // never flagged-and-shown, because this packet writes into the conversation.
  // type/from/to/syncId/reply/ek/wrapped are ALL inside it (verifySyncPacket),
  // so after this line every field below is the contact's own word, not the
  // relay's: nothing needs re-checking against a second copy. A packet in the
  // old blob / plaintext-msgs formats cannot verify and is dropped here —
  // the log line just says why.
  if (!verifySyncPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← SYNC         from ${pid(msg.from)} — signature missing or invalid${msg.blob || msg.msgs ? " (legacy blob/plaintext sync format)" : ""}, dropped`);
    return;
  }
  // Sender is the genuine contact, but still only a peer: shape-check what
  // it sent. (msg.to is signed, so isAddressedToMe above already ruled out
  // reflection — a copy aimed at its own sender names someone else.)
  if (typeof msg.syncId !== "string" || !msg.syncId || msg.syncId.length > SYNC_MAX_ID_LEN || typeof msg.reply !== "boolean") {
    mlog.warn(`← SYNC         from ${pid(msg.from)} — malformed syncId/reply, dropped`);
    return;
  }
  markOnline(msg.from);   // only now — handleSignal used to do this before any verification

  if (!msg.reply) {
    if (!validSyncEk(msg.ek)) {
      mlog.warn(`← SYNC_REQ     from ${pid(msg.from)} — no valid ephemeral key (legacy sync request), dropped`);
      return;
    }
    if (isDuplicateInbound(`app_sync:${msg.from}:${msg.syncId}`)) {
      mlog.debug(`← SYNC_REQ     from ${pid(msg.from)} — duplicate within ${DEDUP_WINDOW_MS}ms, suppressed`);
      return;
    }
    mlog.info(`← SYNC_REQ     from ${pid(msg.from)}  id=${pid(msg.syncId)} — replying (wrapped)`);
    try {
      const { priv, pub } = generateX25519Ephemeral();
      const wrapKey = await deriveEphemeralWrapKey(x25519.getSharedSecret(priv, toBytes(msg.ek, 32)));
      const wrapped = await encryptObject(wrapKey, getLast(msg.from));
      sendSignal(buildSyncPacket(contact, { syncId: msg.syncId, reply: true, ek: b64e(pub), wrapped }));
    } catch(e) {
      mlog.warn(`\u2192 SYNC_REPLY   to   ${pid(msg.from)} \u2014 send failed: ${e.message}`);
    }
    return;   // the request carries no messages — nothing to merge on this side
  }

  const pending = pendingSyncs.get(msg.syncId);
  if (!pending || pending.contactId !== msg.from || (Date.now() - pending.createdAt) > SYNC_PENDING_TTL_MS) {
    mlog.debug(`\u2190 SYNC_REPLY   from ${pid(msg.from)} \u2014 no matching pending request, ignored`);
    return;
  }
  if (!validSyncEk(msg.ek) || !msg.wrapped || typeof msg.wrapped !== "object") {
    mlog.warn(`\u2190 SYNC_REPLY   from ${pid(msg.from)} \u2014 missing ephemeral key or wrapped batch, dropped`);
    return;
  }
  // Trial-free: this reply answers a request whose ephemeral WE hold. A
  // second device of the contact answering the same broadcast request
  // brings its own ek and unwraps against the same pending ekPriv, which
  // is why the pending entry is not consumed here.
  let msgs;
  try {
    const wrapKey = await deriveEphemeralWrapKey(x25519.getSharedSecret(pending.ekPriv, toBytes(msg.ek, 32)));
    msgs = await decryptObject(wrapKey, msg.wrapped);
  } catch(e) {
    mlog.warn(`\u2190 SYNC_REPLY   from ${pid(msg.from)} \u2014 unwrap failed, dropped`);
    return;
  }

  const incoming = await sanitizeSyncedMessages(msgs, msg.from, contact.messages);
  const before = contact.messages.length;
  contact.messages = mergeMessages(contact.messages, incoming);
  reconcileDeliveryStatus(contact);
  reconcileMissingDevices(contact);
  const added = contact.messages.length - before;
  const unsigned = incoming.filter(x => x.from === state.publicId && x.valid === false && !x.sig).length;
  mlog.info(`\u2190 SYNC_REPLY   from ${pid(msg.from)} \u2014 +${added} msgs  +wrap${unsigned ? `  (${unsigned} of ours unsigned \u2192 unverified)` : ""}`);
  setSyncStatus("synced with " + contact.name + " \u2713" + (unsigned ? ` \u2014 ${unsigned} unverified (unsigned)` : ""));
  await saveContacts();
  if (state.currentChat === msg.from) renderMessages();
}

/* ══════════════════════════════════════════
   WEBSOCKET
══════════════════════════════════════════ */
/* ══════════════════════════════════════════
   AUTH STATE
   authStep: "idle" | "await_challenge" | "await_ok" | "done"
   After "done" the usual post-connect flow runs. `auth` is the
   createRelayAuth() helper for the CURRENT socket only (see below).
══════════════════════════════════════════ */
const authState = { step: "idle", auth: null };

// SIGNAL_URL is the bootstrap default — used only when we have no local
// truth yet (fresh identity, first load on this origin). Once me.lastRelay
// exists, it's the actual connection target — same "local storage wins"
// rule as sig:relay_info. Computed fresh on every call so an edited
// lastRelay takes effect on the very next connect, not just on reload.
function getSignalUrl() {
  const me = state.contacts[state.publicId];
  return me?.lastRelay || SIGNAL_URL;
}

function connectSignal() {
  const url = getSignalUrl();
  const ws  = new WebSocket(url);
  state.ws  = ws;
  ws.onopen = () => {
    mlog.info(`WS         connected  ${url}`);
    authState.step = "idle";
    startAuth(url);   // url = what THIS socket dialed — the relay host the proof gets bound to
  };
  ws.onclose = () => {
    // stale guard — if state.ws has already moved on to a newer connection
    // (e.g. a deliberate reboot after editing our own relay), this close
    // event belongs to the socket we just replaced. Don't double-reconnect.
    if (state.ws !== ws) {
      mlog.debug("WS         stale close ignored (already reconnected)");
      return;
    }
    setConnected(false);
    authState.step = "idle";
    mlog.warn("WS         disconnected — retrying in 3s");
    setTimeout(connectSignal, WS_RECONNECT_MS);
  };
  ws.onerror = () => ws.close();
  ws.onmessage = (evt) => { try { handleSignal(JSON.parse(evt.data)); } catch(e) {} };
}

// Deliberate reconnect — used when our own lastRelay changes (manual edit
// or, later, an actual migration commit) and we need the live signal
// session to follow it immediately rather than wait for the next natural
// reconnect cycle. Closes the current socket and opens a fresh one right
// away; the stale guard above stops the old socket's onclose from also
// scheduling a redundant reconnect a few seconds later.
function rebootSignal() {
  mlog.info("WS         reboot — relay changed, reconnecting now");
  state.ws?.close(1000, "reboot");
  connectSignal();
}

/* ══════════════════════════════════════════
   RELAY AUTH — one helper for every handshake
   Used by all four places that authenticate to a relay: the main signal
   socket (startAuth), outbound contact relays (getOrOpenRelayConn), the
   MIGRATE test probe (testRelayConnection) and the old-relay drain
   (drainOldRelay). Each used to carry its own copy of
   "ed25519.sign(nonce)" over whatever bytes the relay sent.

   What the proof signs, and why, is documented at buildAuthMessage
   (meshchat-lib.js). The two properties that matter for call sites:
     - the relay host comes from `url` — the URL this socket was opened
       with — never from anything in the challenge;
     - proof() refuses any challenge that isn't exactly AUTH_NONCE_LEN
       bytes, so a relay can't pick what we sign. It THROWS on a bad
       challenge; every caller treats that as a failed handshake and
       drops the connection.
   endpointId / noReceive are part of what's signed, so they're fixed at
   construction and the same values go out in init().
══════════════════════════════════════════ */
function createRelayAuth(url, { endpointId = null, noReceive = false } = {}) {
  const host       = authHostFromUrl(url);
  const parts      = state.shareableKey.split(".");
  const x25519Pub  = base64ToRaw(parts[0]);
  const ed25519Pub = base64ToRaw(parts[1]);
  return {
    host,
    init() {
      const o = {
        type: "sig:auth_init", auth_v: AUTH_VERSION,
        x25519_pub: Array.from(x25519Pub), ed25519_pub: Array.from(ed25519Pub),
      };
      if (endpointId) o.endpoint_id = endpointId;
      if (noReceive)  o.no_receive  = true;
      return o;
    },
    proof(challenge) {
      if (!host) throw new Error("cannot derive relay host from url");
      const nonce = challenge?.nonce;
      if (!Array.isArray(nonce) || nonce.length !== AUTH_NONCE_LEN
          || !nonce.every(b => Number.isInteger(b) && b >= 0 && b <= 255)) {
        throw new Error(`challenge nonce must be exactly ${AUTH_NONCE_LEN} bytes`);
      }
      const message = buildAuthMessage(host, Uint8Array.from(nonce), x25519Pub, ed25519Pub, endpointId, noReceive);
      return { type: "sig:auth_proof", sig: Array.from(ed25519.sign(message, state.keys.signingKeySeed)) };
    },
  };
}

function startAuth(url) {
  authState.auth = createRelayAuth(url, { endpointId: state.endpointId });
  authState.step = "await_challenge";
  state.ws.send(JSON.stringify(authState.auth.init()));
  mlog.info(`AUTH       init  ${pid(state.publicId, { endpointId: state.endpointId })}  host=${authState.auth.host}`);
}

// Possession proof: a signature over the domain-separated auth message
// (see createRelayAuth), not over the raw nonce. Only answered while WE are
// waiting for a challenge on the main socket — a stray challenge at any
// other time is not something to sign.
function handleAuthChallenge(msg) {
  if (authState.step !== "await_challenge" || !authState.auth) {
    mlog.warn(`AUTH       unexpected challenge (step=${authState.step}) — ignored`);
    return;
  }
  try {
    state.ws.send(JSON.stringify(authState.auth.proof(msg)));
    authState.step = "await_ok";
    mlog.info("AUTH       proof sent");
  } catch(e) {
    mlog.err(`AUTH       sign refused: ${e.message} — dropping connection`);
    try { state.ws.close(1008, "bad challenge"); } catch(_) {}
  }
}

function handleAuthOk(msg) {
  if (authState.step !== "await_ok") {
    mlog.warn(`AUTH       unexpected auth_ok (step=${authState.step}) — ignored`);
    return;
  }
  // The relay derives public_id from the keys we presented. Anything else
  // means it didn't authenticate the identity we think it did.
  if (msg.public_id !== state.publicId) {
    mlog.err(`AUTH       auth_ok for a different id (${pid(msg.public_id)} != ${pid(state.publicId)}) — dropping connection`);
    try { state.ws.close(1008, "id mismatch"); } catch(_) {}
    return;
  }
  mlog.info(`AUTH OK    id=${pid(msg.public_id)}`);

  // fully authenticated, run post-connect flow
  authState.step = "done";
  setConnected(true);
  state.ws.send(JSON.stringify({ type: "sig:relay_req" }));
  pollContacts();
  schedulePoll();
}

const AUTH_FAIL_HINTS = {
  auth_version:         "relay and client speak different auth versions — update both",
  relay_not_configured: "this relay has no valid RELAY_WSS_URL set and refuses to authenticate anyone",
  proof_invalid:        "signature rejected — the relay doesn't recognise the host we dialed (RELAY_WSS_URL / RELAY_AUTH_HOSTS), or relay/client versions differ",
};

function handleAuthFail(msg) {
  if (authState.step === "done") {
    mlog.debug(`RELAY      remote rejected unauthenticated traffic  reason=${msg.reason}`);
    return;
  }
  const hint = AUTH_FAIL_HINTS[msg.reason];
  mlog.err(`AUTH FAIL  reason=${msg.reason}  step=${authState.step}${hint ? "  — " + hint : ""}`);
}

let sessionFresh = true;

function handleSignal(msg) {
  switch(msg.type) {
    case "call:invite":	handleCallInvite(msg);  break;
    case "call:claim":  handleCallClaim(msg);   break;
    case "call:cancel": handleCallCancel(msg);  break;
    case "call:end":    handleCallEnd(msg);     break;
	case "call:offer":  handleCallOffer(msg);   break;
	case "call:answer": handleCallAnswer(msg);  break;
	case "call:ice":    handleCallIce(msg);     break;
	case "data:invite":handleDataInvite(msg); break;
	case "data:claim": handleDataClaim(msg);  break;
	case "data:cancel":handleDataCancel(msg); break;
	case "data:end":   handleDataEnd(msg);    break;	
    case "data:offer": handleDataOffer(msg);  break;
    case "data:answer":handleDataAnswer(msg); break;
    case "data:ice":   handleDataIce(msg);    break;
	case "session:propose": handleX4DHPropose(msg); break;
	case "session:ack":     handleX4DHAck(msg);     break;
	
	
    case "sig:auth_challenge": handleAuthChallenge(msg); break;
    case "sig:auth_ok":        handleAuthOk(msg);        break;
    case "sig:auth_fail":      handleAuthFail(msg);      break;
    case "sig:relay_info":
      if (state.contacts[state.publicId]) {
        const me     = state.contacts[state.publicId];
        const isFresh = !me.lastRelay;   // no local truth yet — first time this identity has loaded here

        mlog.info(`RELAY_INFO version = ${msg.version || "?"} (local = ${CLIENT_VERSION})`);

        if (isFresh && msg.wss) {
          me.lastRelay = msg.wss;
          // Placeholder, not a confirmed fact — this is just whichever relay
          // happened to answer first, the lowest-confidence source there is.
          // lastRelaySeen=0 keeps it that way: any genuinely-dated record that
          // arrives later via restore/backup (even an old one) will correctly
          // outrank it through updateRelay's timestamp guard. Stamping this
          // with Date.now() would make "we just discovered this" look like
          // "we just confirmed this," letting a fresh guess beat real history.
          me.lastRelaySeen = 0;
          mlog.info(`RELAY_INFO fresh — adopted wss=${msg.wss} (placeholder, pending confirmation)`);
        } else if (msg.wss && msg.wss !== me.lastRelay) {
          // confirmation only — local storage is the source of truth once we have one.
          // A deliberate migration is the only thing allowed to change lastRelay.
          // lastRelaySeen is deliberately left untouched here too — we didn't
          // confirm anything, we ignored a contradicting announcement.
          mlog.warn(`RELAY_INFO mismatch — server says wss=${msg.wss}  local=${me.lastRelay}  keeping local`);
        }

        // shareableKey reflects OUR local truth, not whatever this connection just announced
        const baseKey = state.shareableKey.split(".").slice(0, 2).join(".");
        state.shareableKey = me.lastRelay
          ? baseKey + "." + btoa(me.lastRelay)
          : baseKey;
        me.shareableKey = state.shareableKey;

        // Close any outbound relay connection we may have opened to this host before
        // realising it's the one we're already signal-connected to — keyed on the
        // literal announced host, independent of the fresh/local-truth decision above.
        if (msg.wss) {
          const ownHost = relayHostname(msg.wss);
          if (ownHost && relayConns[ownHost]) {
            mlog.info(`RELAY_INFO closing redundant conn to signal host  host=${ownHost}`);
            relayConns[ownHost].ws?.close(1000, "same relay");
            delete relayConns[ownHost];
          }
        }
        saveContacts();
      }
      // vapidPublicKey is per-relay, not per-identity — every relay_info
      // (fresh login, ordinary reconnect, or post-migration reconnect)
      // carries whichever relay we're CURRENTLY connected to's key.
      // ensurePushSubscription() is itself the guard against redundant
      // resubscribes on an ordinary reconnect to the same relay — see its
      // pushSyncedRelayWss check.
      state.vapidPublicKey = msg.vapidPublicKey || null;
      ensurePushSubscription();
      break;

    case "sig:seen":
      mlog.debug(`SIG seen       ${pid(msg.id)}`);
      if (msg.id === state.publicId) {
        markOnline(msg.id);
        if (sessionFresh) {
          sendRestoreAckPing(state.publicId);
          mlog.info(`→ RESTORE_ACK  to self — fresh start, skipping handshake`);
        }
      } else if (state.contacts[msg.id]) {
        markOnline(msg.id);
        if (canSendRestoreRequest(msg.id)) sendRestoreRequest(msg.id);
        if (sessionFresh) {
          sendRestoreAckPing(msg.id);
          mlog.info(`→ RESTORE_ACK  to   ${pid(msg.id)} — fresh, asking for peer backup`);
        }
      } else if (sessionFresh) {
        sendRestoreAckPing(msg.id);
        mlog.info(`→ RESTORE_ACK  to   ${pid(msg.id)} — fresh, asking for peer backup`);
      }
      renderContactList();
      break;

    case "sync:restore_req":			markOnline(msg.from);		handleRestoreRequest(msg); 	break;
    case "sync:restore_ack":     		handleRestoreAck(msg);     	break;
    case "sync:restore_push":         	handleRestorePush(msg);    	break;
    case "sync:token_req":  		 	markOnline(msg.from); 		handleTokenRequest(msg);  	break;
    case "sync:token_resp": 		 	markOnline(msg.from); 		handleTokenResponse(msg); 	break;
    case "app:message":              	receiveMessage(msg);       	break;
    case "app:migrate":               	handleMigrate(msg);        	break;
	case "app:burn": 					handleBurn(msg); 			break;
    case "app:sync":         			handleMsgExchange(msg);    	break;   // markOnline now happens inside, after signature verification
    case "sync:backup_offer":         	handleBackupOffer(msg);    	break;
    case "sync:backup_accept":        	handleBackupAccept(msg);   	break;
    case "sync:backup_push":          	handleBackupPush(msg);     	break;

    default: mlog.debug(`SIG unknown type=${msg.type}`);
  }
}

function sendSignal(obj) {
  if (state.ws?.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify(obj));
  // piggyback protocol traffic on open relay connections — never opens one, never resets timer
  if (obj.to && obj.type !== "app:message") sendToRelay(parseAddress(obj.to).id || obj.to, obj, false);
}

/* ══════════════════════════════════════════
   RELAY CONNECTIONS
   Keyed by relay hostname. Each entry:
     { ws, timer, queue, ready }
   Messages only open connections.
   Protocol traffic piggybacks if open, drops if not.
   Timer: 30s inactivity → graceful close (persistent entries exempt).
   Incoming: piped through handleSignal as-is.

   AUTH: every relay connection authenticates the identity — same chain
   connectSignal uses for the main signal socket (startAuth).
══════════════════════════════════════════ */
const relayConns     = {};   // hostname → { ws, timer, queue:[], ready:false, outbound:true }

function relayHostname(url) {
  try { return new URL(url).hostname; } catch { return null; }
}

function resetRelayTimer(hostname) {
  const entry = relayConns[hostname];
  if (!entry) return;
  if (entry.persistent) return;   // persistent relay — never idle-close
  clearTimeout(entry.timer);
  entry.timer = setTimeout(() => {
    mlog.info(`RELAY      idle close  host=${hostname}`);
    entry.ws?.close(1000, "idle");
    delete relayConns[hostname];
  }, RELAY_IDLE_MS);
}

// Disposable connectivity probe for the MIGRATE panel — "is this a relay
// that speaks the protocol correctly" (full auth chain), not just
// "does a socket open." Deliberately separate from relayConns: never
// registered, never reused, always closed on its own regardless of
// outcome. Resolves { ok, reason? } rather than throwing, since a failed
// test is an expected, displayable outcome, not an error.
const RELAY_TEST_TIMEOUT_MS = 5000;

function testRelayConnection(url) {
  return new Promise((resolve) => {
    let settled = false;
    let ws;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws?.close(1000, "test complete"); } catch(e) {}
      resolve(result);
    };

    try {
      ws = new WebSocket(url);
    } catch(e) {
      resolve({ ok: false, reason: "invalid url" });
      return;
    }

    const timer = setTimeout(() => finish({ ok: false, reason: "timeout" }), RELAY_TEST_TIMEOUT_MS);

    let step = "idle";
    // no_receive is part of what the proof signs (see createRelayAuth), so
    // a relay in the middle can't flip it.
    const auth = createRelayAuth(url, { noReceive: true });

    ws.onopen = () => {
      step = "await_challenge";
      // no_receive: this probe closes itself the instant auth_ok arrives — it
      // must never be registered as a recipient server-side, or a buffer
      // flush racing the deliberate close can either warn harmlessly (the
      // common case) or, in the unlucky ordering, have the server delete a
      // buffered packet (e.g. a migrate breadcrumb) it believes was delivered
      // to a socket that was actually already gone or about to discard it.
      ws.send(JSON.stringify(auth.init()));
    };

    ws.onmessage = async (evt) => {
      try {
        const msg = JSON.parse(evt.data);

        if (step === "await_challenge" && msg.type === "sig:auth_challenge") {
          // proof() throws on a malformed challenge — caught below, reported as a failed test
          ws.send(JSON.stringify(auth.proof(msg)));
          step = "await_ok";
          return;
        }

        if (step === "await_ok" && msg.type === "sig:auth_ok") {
          finish({ ok: true });
          return;
        }

        if (msg.type === "sig:auth_fail") {
          finish({ ok: false, reason: msg.reason || "auth_fail" });
          return;
        }
        // anything else during a test is ignored — this is a probe, not a real session
      } catch(e) {
        finish({ ok: false, reason: "error: " + e.message });
      }
    };

    ws.onerror = () => finish({ ok: false, reason: "connection error" });
    ws.onclose = () => finish({ ok: false, reason: "closed early" });
  });
}

function getOrOpenRelayConn(url, messageOnly) {
  const hostname = relayHostname(url);

  if (!hostname) return null;

  // same as our own home relay — never open a second connection to the
  // host we're already signal-connected to. Every caller already falls
  // back to sendSignal/state.ws when this returns null, so the home
  // relay continues to be reached, just over the existing socket instead
  // of a redundant duplicate that gets separately registered server-side.
  if (hostname === relayHostname(getSignalUrl())) {
    mlog.debug(`RELAY      skipping conn to home relay  host=${hostname}`);
    return null;
  }

  // only reuse connections WE opened — never piggyback on inbound
  if (relayConns[hostname]?.outbound) return relayConns[hostname];
  if (relayConns[hostname] && !relayConns[hostname].outbound) {
    mlog.debug(`RELAY      skipping inbound conn  host=${hostname}`);
    return null;
  }

  if (!messageOnly) return null;   // don't open for protocol traffic

  const entry = { ws: null, timer: null, queue: [], ready: false, outbound: true, authStep: "idle" };
  relayConns[hostname] = entry;

  // connection timeout — if not open within 5s, give up and fall back
  const connectTimeout = setTimeout(() => {
    if (!entry.ready) {
      mlog.warn(`RELAY      connect timeout  host=${hostname}`);
      entry.ws?.close();
    }
  }, RELAY_CONNECT_TIMEOUT_MS);

  try {
    const ws = new WebSocket(url);
    entry.ws = ws;
    const auth = createRelayAuth(url, { endpointId: state.endpointId });

    ws.onopen = () => {
      clearTimeout(connectTimeout);
      entry.authStep = "await_challenge";
      ws.send(JSON.stringify(auth.init()));
      mlog.info(`RELAY      open, authing  host=${hostname}  ${pid(state.publicId, { endpointId: state.endpointId })}`);
    };

    ws.onmessage = async (evt) => {
      try {
        const msg = JSON.parse(evt.data);

        // ── challenge ──
        if (entry.authStep === "await_challenge" && msg.type === "sig:auth_challenge") {
          // A relay we dialed for a contact is exactly the kind of party that
          // might send a hostile challenge — proof() refuses anything but a
          // well-formed one, and a refusal ends the connection.
          try {
            ws.send(JSON.stringify(auth.proof(msg)));
          } catch(e) {
            mlog.warn(`RELAY      auth sign refused  host=${hostname}  err=${e.message} — closing`);
            ws.close();
            return;
          }
          entry.authStep = "await_ok";
          mlog.info(`RELAY      auth proof sent  host=${hostname}`);
          return;
        }

        // ── ok — authed, now ready to send ──
        if (entry.authStep === "await_ok" && msg.type === "sig:auth_ok") {
          entry.authStep = "done";
          entry.ready    = true;
          mlog.info(`RELAY      authed, flushing ${entry.queue.length} msg(s)  host=${hostname}`);
          entry.queue.forEach(raw => ws.send(raw));
          entry.queue = [];
          return;
        }

        // ── auth fail ──
        if (msg.type === "sig:auth_fail") {
          mlog.warn(`RELAY      auth failed  step=${entry.authStep}  host=${hostname}  reason=${msg.reason}`);
          ws.close();
          return;
        }

        // sig:auth_* belongs to THIS connection's own handshake, handled
        // above — never to handleSignal, whose auth handlers drive the MAIN
        // socket's state. Without this, a stray challenge/ok/fail arriving
        // on a contact-relay socket after its handshake was routed there.
        if (typeof msg.type === "string" && msg.type.startsWith("sig:auth_")) {
          mlog.debug(`RELAY      stray ${msg.type} ignored  host=${hostname}  step=${entry.authStep}`);
          return;
        }

        // ── anything else passes through normally ──
        handleSignal(msg);

      } catch(e) {
        mlog.warn(`RELAY      onmessage error  host=${hostname}  err=${e.message}`);
      }
    };

    ws.onerror = () => {
      mlog.warn(`RELAY      error  host=${hostname}`);
      ws.close();
    };

    ws.onclose = () => {
      clearTimeout(connectTimeout);
      mlog.info(`RELAY      closed  host=${hostname}`);
      clearTimeout(entry.timer);
      if (relayConns[hostname] === entry) delete relayConns[hostname];
      // flush any unsent queued messages through main signal server
      if (entry.queue.length) {
        mlog.info(`RELAY      flushing ${entry.queue.length} queued msg(s) via signal`);
        entry.queue.forEach(raw => {
          try { sendSignal(JSON.parse(raw)); } catch(e) {}
        });
        entry.queue = [];
      }
    };

  } catch(e) {
    mlog.warn(`RELAY      open failed  host=${hostname}  err=${e.message}`);
    delete relayConns[hostname];
    return null;
  }

  return entry;
}
const MIGRATE_DRAIN_DELAY_MS = 10_000;
const SIGNAL_READY_TIMEOUT_MS = 10_000;  // how long a migrate notice waits for the new socket to authenticate
const SIGNAL_READY_POLL_MS    = 100;
const MIGRATE_DRAIN_OPEN_MS  = 3_000;
let migrationLocked = false;

function drainOldRelay(url) {
  if (!url) { migrationLocked = false; return; }
  let recovered = 0;
  const ws = new WebSocket(url);
  let step = "idle", closeTimer;
  const auth = createRelayAuth(url);   // no endpoint_id: this is a drain, not a routable session

  ws.onopen = () => {
    step = "await_challenge";
    ws.send(JSON.stringify(auth.init()));
  };

  ws.onmessage = async (evt) => {
    const msg = JSON.parse(evt.data);
    if (step === "await_challenge" && msg.type === "sig:auth_challenge") {
      try {
        ws.send(JSON.stringify(auth.proof(msg)));
      } catch(e) {
        mlog.warn(`MIGRATE    drain — auth sign refused: ${e.message} — closing`);
        ws.close();
        return;
      }
      step = "await_ok";
      return;
    }
    if (step === "await_ok" && msg.type === "sig:auth_ok") {
      step = "draining";
      mlog.info(`MIGRATE    drain — connected to old relay, waiting for flush`);
      closeTimer = setTimeout(() => ws.close(1000, "drain complete"), MIGRATE_DRAIN_OPEN_MS);
      return;
    }
    if (msg.type === "sig:auth_fail") { ws.close(); return; }
    // stray sig:auth_* after the handshake — not a recovered message, and
    // never something to hand to handleSignal (it drives the MAIN socket's auth state)
    if (typeof msg.type === "string" && msg.type.startsWith("sig:auth_")) return;
	
	// Our own breadcrumb, consumed by our own drain — buf_deliver just
    // deleted it server-side. Put it straight back so a straggler device
    // arriving after we've disconnected can still find it. Reuse the
    // blob/sig as-is — same fact, no re-encryption needed.
	if (msg.type === "app:migrate" && msg.from === state.publicId && parseAddress(msg.to).id === state.publicId) {
	  ws.send(JSON.stringify(msg));
	  mlog.info(`MIGRATE    drain — own breadcrumb consumed, replanted`);
	  return;
	}
	recovered++;
    handleSignal(msg);
  };

  ws.onclose = () => {
    clearTimeout(closeTimer);
    if (recovered > 0) {
      mlog.warn(`MIGRATE    drain recovered ${recovered} msg(s) left at old relay — a contact hadn't picked up the migrate notice in time`);
    } else {
      mlog.debug(`MIGRATE    drain — nothing left behind`);
    }
    migrationLocked = false;
  };
  ws.onerror = () => ws.close();
}

/* ══════════════════════════════════════════
   ROUTING RULE — read this before touching send logic
   
   Every outbound MESSAGE goes to the CONTACT'S relay WSS.
   Never to our own relay. Never based on online presence.
   
   state.online / seen signals = UI only (green dot).
   They have NO effect on routing decisions.

   Priority:
     1. contact.lastRelay known → sendToRelay (opens if needed)
     2. no lastRelay            → sendSignal (our main WSS, last resort)

   sendSignal = our own relay = only for contacts with no known relay.
   If their relay is unreachable, the fallback lands on our main WSS,
   which will then buffer the message in the local file queue.
══════════════════════════════════════════ */
function sendToRelay(contactId, obj, messageOnly) {
  const contact = state.contacts[contactId];
  if (!contact?.lastRelay) return false;

  const entry = getOrOpenRelayConn(contact.lastRelay, messageOnly);
  if (!entry) return false;

  const raw = JSON.stringify(obj);
  if (entry.ready && entry.ws?.readyState === WebSocket.OPEN) {
    entry.ws.send(raw);
  } else if (!entry.ready) {
    entry.queue.push(raw);   // will flush in onopen
  } else {
    // ready flag stale — connection dropped between reconnects, queue it
    entry.ready = false;
    entry.queue.push(raw);
  }

  if (messageOnly) resetRelayTimer(relayHostname(contact.lastRelay));
  return true;
}

// Same send mechanics as sendToRelay, but addressed by a literal URL
// instead of a contact's lastRelay — for the two cases where there's no
// contact relationship to route through:
//   - notifying another of OUR OWN devices still parked at the relay we
//     just left (no lastRelay lookup applies to ourselves)
//   - replanting a breadcrumb at a relay we're passively leaving behind
// Deliberately has NO sendSignal fallback. sendToRelay's fallback makes
// sense because "couldn't reach contact's relay" can still be salvaged by
// our own relay buffering it for them. Here there is no salvage path —
// this packet's entire purpose is "reach this specific relay," and our
// own relay buffering it under our own identity wouldn't deliver it to
// anyone. If the URL is unreachable, the packet is dropped; the caller
// logs and moves on rather than silently misrouting it elsewhere.
function sendViaRelayUrl(url, obj) {
  const entry = getOrOpenRelayConn(url, true);
  if (!entry) return false;

  const raw = JSON.stringify(obj);
  if (entry.ready && entry.ws?.readyState === WebSocket.OPEN) {
    entry.ws.send(raw);
  } else if (!entry.ready) {
    entry.queue.push(raw);
  } else {
    entry.ready = false;
    entry.queue.push(raw);
  }

  resetRelayTimer(relayHostname(url));
  return true;
}

/* ══════════════════════════════════════════
   AUDIO MESSAGES
   audioCache: msgId → { encBlob, mimeType }
   Raw audio is encrypted immediately and stored
   in memory only — never hits localStorage.
   Decrypt happens at render time so the element
   is ready before the user clicks play.
   Object URL is revoked after playback ends.
══════════════════════════════════════════ */
const audioCache = {};
const imageCache = {};
// msgId → { envelope, payload } — feeds the packet-info (ⓘ) inspector on
// each message bubble (meshchat-gui.js). In-memory only, same tier as
// audioCache/imageCache above: a message from before this session (page
// reload, or restored via backup/sync rather than sent/received live)
// simply has no entry, and the inspector says so rather than fabricating
// one. As of the per-device X4DH wire-key pass, `envelope` here is only
// ONE representative copy out of potentially several genuinely different
// per-device ciphertexts (see sendFannedX4DH) — good enough to inspect
// the payload/sig shape, not a claim that every device received this
// exact blob.
const packetCache = {};

let mediaRecorder = null;
let audioChunks   = [];

async function startAudioRecord() {
  if (mediaRecorder) return;
  if (!state.currentChat) return;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    mediaRecorder = new MediaRecorder(stream, { mimeType: "audio/webm" });
    audioChunks   = [];
    mediaRecorder.ondataavailable = e => audioChunks.push(e.data);
    mediaRecorder.onstop = async () => {
      const blob = new Blob(audioChunks, { type: "audio/webm" });
      stream.getTracks().forEach(t => t.stop());
      mediaRecorder = null;
      document.getElementById("audioBtn").classList.remove("recording");
      mlog.info(`AUDIO      recorded  size=${blob.size}b`);
      await sendAudioMessage(blob);
    };
    mediaRecorder.start();
    document.getElementById("audioBtn").classList.add("recording");
    mlog.info("AUDIO      recording started");
  } catch(e) {
    mlog.err("AUDIO      mic error: " + e.message);
    mediaRecorder = null;
  }
}

function stopAudioRecord() {
  if (mediaRecorder?.state === "recording") mediaRecorder.stop();
}

// Resolves once the image has been handed to the send path, so a caller can
// send a following text after it (see sendMessage).
async function sendImageMessage(file, peerId = state.currentChat) {
  if (!peerId) return;
  const contact = state.contacts[peerId];
  if (!contact?.encKey) return;

  const bitmap = await createImageBitmap(file);
  const MAX = 800;
  const scale = Math.min(1, MAX / Math.max(bitmap.width, bitmap.height));
  const w = Math.round(bitmap.width  * scale);
  const h = Math.round(bitmap.height * scale);
  const canvas = Object.assign(document.createElement("canvas"), { width: w, height: h });
  canvas.getContext("2d").drawImage(bitmap, 0, 0, w, h);

  const blob = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", 0.85));
  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload  = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });

  const base64   = dataUrl.substring(dataUrl.indexOf(",") + 1);
  const mimeType = "image/jpeg";
  const ts       = Date.now();
  const id       = crypto.randomUUID();
  const sig      = signMessage({ id, from: state.publicId, type: "image", mimeType, ts }, peerId);

  let status = "failed";
  let sentN  = null;
  let ackPointer = {};
  try {
    const me       = state.contacts[state.publicId];
    const relay    = me?.lastRelay ? { wss: me.lastRelay } : undefined;

    sentN = nextSendCounter(peerId);
    ackPointer = getAckPointer(peerId) || {};
    const payload = { id, type: "image", data: base64, mimeType, ts, ...(sig ? { sig } : {}), deviceId: state.deviceId, endpointId: state.endpointId, n: sentN, ...ackPointer, ...(relay ? { relay } : {}) };

    const encBlob = await encryptObject(state.encKey, { data: base64, mimeType });
    imageCache[id] = { encBlob, mimeType };

    const res = await sendContent(peerId, payload, { label: "IMAGE" });
    packetCache[id] = { envelope: res.fanned?.envelopes[0] || null, payload };
    status = res.outcome;
    if (res.fanned) mlog.info(`→ IMAGE        to   ${pid(peerId)}  ${w}×${h}  ${fanSummary(res.fanned)}`);
  } catch(e) {
    mlog.err(`→ IMAGE        to   ${pid(peerId)} — send failed: ${e.message}`);
  }

  const stored = { id, from: state.publicId, type: "image", mimeType, ts, ...(sig ? { sig } : {}), valid: true, status, deviceId: state.deviceId, n: sentN, ...ackPointer };
  contact.messages = mergeMessages(contact.messages, [stored]);
  if (status === "sent") sendSelfSync(contact.publicId, stored);   // stub only — see sendSelfSync
  await saveContacts();
  renderMessages();
  updateContactPreview();   // sidebar preview otherwise only ever updates on incoming traffic
}

async function sendAudioMessage(blob) {
  if (!state.currentChat) return;
  const peerId = state.currentChat;   // the chat may be switched while we await
  const contact = state.contacts[peerId];
  if (!contact?.encKey) return;

  const reader = new FileReader();
  reader.onloadend = async () => {
    const result   = reader.result;
    const base64   = result.substring(result.indexOf(",") + 1);
    const ts       = Date.now();
    const id       = crypto.randomUUID();
    const mimeType = blob.type;
    const sig      = signMessage({ id, from: state.publicId, type: "audio", mimeType, ts }, peerId);

    let status = "failed";
    let sentN  = null;
    let ackPointer = {};
    try {
      const me       = state.contacts[state.publicId];
      const relay    = me?.lastRelay ? { wss: me.lastRelay } : undefined;

      sentN = nextSendCounter(peerId);
      ackPointer = getAckPointer(peerId) || {};
      const payload = { id, type: "audio", data: base64, mimeType, ts, ...(sig ? { sig } : {}), deviceId: state.deviceId, endpointId: state.endpointId, n: sentN, ...ackPointer, ...(relay ? { relay } : {}) };

      // store encrypted in memory cache — never raw
      const encBlob = await encryptObject(state.encKey, { data: base64, mimeType });
      audioCache[id] = { encBlob, mimeType };

      const res = await sendContent(peerId, payload, { label: "AUDIO" });
      packetCache[id] = { envelope: res.fanned?.envelopes[0] || null, payload };
      status = res.outcome;
      if (res.fanned) mlog.info(`→ AUDIO        to   ${pid(peerId)}  size=${blob.size}b  ${fanSummary(res.fanned)}`);
    } catch(e) {
      mlog.err(`→ AUDIO        to   ${pid(peerId)} — send failed: ${e.message}`);
    }

    // stub in messages — data stays in audioCache only
    const stored = { id, from: state.publicId, type: "audio", mimeType, ts, ...(sig ? { sig } : {}), valid: true, status, deviceId: state.deviceId, n: sentN, ...ackPointer };
    contact.messages = mergeMessages(contact.messages, [stored]);
    if (status === "sent") sendSelfSync(contact.publicId, stored);   // stub only — see sendSelfSync
    await saveContacts();
    renderMessages();
    updateContactPreview();   // sidebar preview otherwise only ever updates on incoming traffic
  };
  reader.readAsDataURL(blob);
}

async function getAudioUrl(msgId) {
  const cached = audioCache[msgId];
  if (!cached) {
    mlog.warn(`AUDIO      no cache entry for ${msgId}`);
    return null;
  }
  try {
    const plain = await decryptObject(state.encKey, cached.encBlob);
    mlog.debug(`AUDIO      decrypted ok  mimeType=${plain.mimeType}  dataLen=${plain.data?.length}`);
    const bytes = Uint8Array.from(atob(plain.data), c => c.charCodeAt(0));
    const blob  = new Blob([bytes], { type: cached.mimeType });
    return URL.createObjectURL(blob);
  } catch(e) {
    mlog.warn(`AUDIO      decrypt failed for ${msgId}: ${e.message}`);
    return null;
  }
}

/* ══════════════════════════════════════════
   PUSH NOTIFICATIONS
   Opt-in, per-device (see server.py/protocol.md for the wire side).
   Preference is a local-only on/off flag (loadPushPref/savePushPref) —
   the actual PushSubscription object lives in the browser, obtained via
   the service worker's PushManager, keyed to whichever relay's VAPID
   public key was current at subscribe time.

   ensurePushSubscription() is the single entry point that keeps browser
   subscription + relay registration in sync with the current relay. It's
   deliberately safe to call often (relay_info fires on every connect,
   including ordinary reconnects) — pushSyncedRelayWss short-circuits the
   common case, and the key-mismatch check handles the one case that
   actually needs work: a migration having moved us to a relay whose
   VAPID key differs from whatever the browser is currently subscribed
   under. No special-cased "migration path" is needed for the subscribe
   side as a result — see commitMigration()/notifyMigration() for the
   one thing that IS migration-specific: proactively telling the OLD
   relay to drop our subscription rather than leaving it to go silently
   stale there.
══════════════════════════════════════════ */
function loadPushPref() { return state.settings.push === true; }
function savePushPref(enabled) { setSetting("push", !!enabled); }

function pushSupported() {
  return "serviceWorker" in navigator && "PushManager" in window;
}

async function ensurePushSubscription() {
  if (!loadPushPref()) return;
  if (!state.vapidPublicKey) return;   // no relay_info received yet this connection
  if (!state.endpointId) return;       // subscriptions are keyed by endpointId on the relay — nothing to key on yet
  if (!pushSupported()) {
    mlog.warn("PUSH       not supported in this browser — leaving preference as-is");
    return;
  }
  const wss = getSignalUrl();
  if (state.pushSyncedRelayWss === wss) return;   // already synced with this relay this session

  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();

    // desiredKey/currentKey comparison — a subscription created against a
    // DIFFERENT relay's VAPID key (this only ever happens right after a
    // migration) is cryptographically dead weight; the push service will
    // never accept a JWT signed by a key other than the one presented at
    // subscribe time. Detecting the mismatch here is what lets migration
    // "just work" through this same function rather than needing its own
    // resubscribe call.
    const desiredKey = base64ToRaw(state.vapidPublicKey);
    const currentKey = sub?.options?.applicationServerKey
      ? new Uint8Array(sub.options.applicationServerKey) : null;
    const keyMatches = currentKey && currentKey.length === desiredKey.length
      && currentKey.every((b, i) => b === desiredKey[i]);

    if (sub && !keyMatches) {
      await sub.unsubscribe();
      mlog.info("PUSH       dropped subscription tied to a different relay's key");
      sub = null;
    }
    if (!sub) {
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: desiredKey });
      mlog.info("PUSH       browser subscription created");
    }

    const json = sub.toJSON();
    sendSignal({
      type: "sig:push_subscribe", from: state.publicId, endpointId: state.endpointId,
      subscription: { endpoint: json.endpoint, keys: json.keys },
    });
    state.pushSyncedRelayWss = wss;
    mlog.info(`PUSH       registered with relay  ${wss}`);
  } catch(e) {
    mlog.warn("PUSH       subscribe failed: " + e.message);
  }
}

// user-facing: called from the edit-contact (self) checkbox. Turning OFF
// unsubscribes both the browser (so it stops waking this tab/SW for
// nothing) and the current relay. Does NOT touch any OTHER relay this
// identity may have subscriptions parked at from a past migration — same
// "best-effort, not a durable guarantee" tier as the rest of this feature.
async function togglePushPref(enabled) {
  if (enabled) {
    savePushPref(true);
    state.pushSyncedRelayWss = null;   // force ensurePushSubscription to actually run
    await ensurePushSubscription();
  } else {
    savePushPref(false);
    try {
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.getSubscription();
      if (sub) await sub.unsubscribe();
    } catch(e) {}
    sendSignal({ type: "sig:push_unsubscribe", from: state.publicId, endpointId: state.endpointId });
    state.pushSyncedRelayWss = null;
    mlog.info("PUSH       unsubscribed");
  }
}

/* ══════════════════════════════════════════
   MESSAGING
══════════════════════════════════════════ */

/* ── receiving app:message (R1, 0.8.0) ──
   Two blob forms arrive here:
     v:3  a CHAIN message. Its header { g, i, t } names a generation and a chain
          position; the tag t belongs to exactly one receive chain, so we find the
          session without trying them all (and without any KDF work for a packet
          that is not ours). Decrypted under the one-time key of that position.
     v:2  an envelope-bound blob under the legacy static-static key: the HELLO and
          nothing else (receiveMessage drops anything else that arrives this way).
          It is what lets a first contact with no session yet be heard at all.
   deviceId — the piece of information that would tell us WHICH session — lives
   INSIDE the encrypted payload by deliberate design (see protocol.md's Device
   Identity section), so the header cannot name it; the tag does the narrowing.

   `commit` is the result of verifyEnvelope, which receiveMessage now runs BEFORE
   decrypting: a chain advances (consuming the key, storing skipped ones) only for a
   packet whose envelope signature verified — rule 2 of the PERSISTENCE CONTRACT.
   With commit false the packet is still decrypted, from a copy, and nothing changes.
   Authenticated-but-unreadable packets count towards dropping the session
   (registerChainStrike); an unsigned one never does.

   Returns { plain, viaX4DH, theirDeviceId, keyLabel, chainDirty } — theirDeviceId
   and keyLabel are set only when a session matched; chainDirty means a chain was
   advanced and the session store must be written (receiveMessage does it, after the
   message is saved). Throws if nothing opens it, same failure shape as before —
   callers catch this exactly as they did.
── */
async function decryptIncomingMessage(msg, commit) {
  if (msg.blob && msg.blob.v === 3) return decryptChainIncoming(msg, commit);
  const plain = await decryptMessage(msg.blob, state.contacts[msg.from].encKey, envelopeAad(msg.type, msg.from, msg.to));
  return { plain, viaX4DH: false, theirDeviceId: null, keyLabel: null, chainDirty: false };
}

async function decryptChainIncoming(msg, commit) {
  const fromId = msg.from, blob = msg.blob;
  const h = parseChainHeader(blob.h);
  if (!h) throw new Error("bad chain header");
  const aad = chainAad(msg.type, msg.from, msg.to, h.g, h.i, h.dh, h.pn);
  // most recently established first — a cheap "most likely still active" order; the tag makes it matter little
  const devices = Object.entries(state.x4dhSessions[fromId] || {})
    .sort(([, a], [, b]) => (b.establishedAt || 0) - (a.establishedAt || 0));

  let strike = null;
  search:
  for (const [theirDeviceId] of devices) {
    for (const cand of await x4dhGenCandidates(fromId, theirDeviceId, h.g)) {
      const res = await withChainLock(`${fromId}:${theirDeviceId}`, () => tryChainCandidate(cand.G, h, blob, aad, commit));
      if (res.status === "nomatch") continue;
      if (res.status === "ok") {
        x4dhChainStrikes.delete(`${fromId}:${theirDeviceId}`);
        if (res.stepped) mlog.info(`X4DH       R2 receive step  ${pid(fromId, { deviceId: theirDeviceId })}  new chain from dh=${h.dh.slice(0, 6)}  its previous chain had ${h.pn}`);
        return { plain: res.plain, viaX4DH: true, theirDeviceId, keyLabel: cand.label, chainDirty: res.dirty };
      }
      if (res.status === "consumed" && res.replay) {
        const e = new Error("replayed chain packet (position already consumed, same iv) — dropped");
        e.quiet = true;
        throw e;
      }
      // The tag matched, so this IS the sender's chain — no other candidate can be. A retired
      // generation failing proves nothing about the live session (late packets, grace expiry).
      if (cand.label !== "retired") {
        strike = { theirDeviceId, why: res.status === "consumed" ? "position already used, different iv" : res.status === "toofar" ? "position too far ahead" : res.status === "bad" ? "ratchet header impossible for our state" : "does not decrypt" };
      }
      break search;
    }
  }
  if (strike && commit) await registerChainStrike(fromId, strike.theirDeviceId, strike.why);
  throw new Error(strike ? `chain packet unreadable (${strike.why})` : "no session matches this chain header");
}

/* ══════════════════════════════════════════
   SELF-SYNC — receive side (see sendSelfSync for the why)
   A "selfsync" payload is an ordinary app:message from OUR OWN identity
   whose plaintext carries { peerId, msg }: a copy of something another
   device of ours just sent to contact `peerId`. Merged straight into that
   contact's conversation as one of OUR messages.

   Hard rules, each one closing a specific hole:
     - msg.from MUST be us. A contact can never sync anything into our
       conversations — checked here even though the outer decrypt/verify
       path already resolves `contact` from msg.from.
     - `valid` MUST be true. receiveMessage normally displays an
       unverified message with a warning; that leniency is wrong here,
       since this merges into a DIFFERENT conversation than the sender
       field suggests. Unverified → dropped, never shown.
     - Never sends anything back: no delivery ack, no re-fan. The send
       side is only ever triggered by a local user action, so a received
       copy can't ping-pong between siblings.
     - Never bumps unread — these are our own messages.
     - ackTrusted is deliberately NOT set: provenance here is "a sibling
       told me", not "composed or received live on this device" (see the
       trust gate in mergeMessages), so the copy sits at its baseline
       (ts, id) position.
     - The embedded n is kept on the stored message but NEVER fed to
       recordKnownDevice — it's a per-(device, contact) counter for the
       peer conversation, not a sequence for the self channel.
     - Whitelisted field copy, not a spread: the inner object is
       attacker-shaped as far as this function is concerned (a
       compromised sibling is inside the trust model, but sloppy
       spreading would still let junk fields land in stored messages).
══════════════════════════════════════════ */
async function handleSelfSync(msg, plain, valid) {
  const fromDisp = pid(state.publicId, { deviceId: plain.deviceId, endpointId: plain.endpointId });
  if (msg.from !== state.publicId) {
    mlog.warn(`← SELFSYNC     from ${pid(msg.from)} — not from our own identity, dropped`);
    return;
  }
  if (!valid) {
    mlog.warn(`← SELFSYNC     from ${fromDisp} — signature invalid, dropped`);
    return;
  }
  if (plain.deviceId === state.deviceId) {
    mlog.debug(`← SELFSYNC     own echo, ignored`);
    return;
  }

  const peerId = plain.peerId;
  const inner  = plain.msg;
  const peer   = state.contacts[peerId];
  if (!peer || peer.blocked || peerId === state.publicId) {
    mlog.debug(`← SELFSYNC     from ${fromDisp} — peer=${pid(peerId)} unknown/blocked/self, ignored`);
    return;
  }
  if (!inner || typeof inner.id !== "string" || inner.id.length > 64 || !Number.isFinite(inner.ts)) {
    mlog.warn(`← SELFSYNC     from ${fromDisp} — malformed inner message, dropped`);
    return;
  }

  const m = { id: inner.id, from: state.publicId, ts: inner.ts, valid: true, status: "sent" };
  const t = inner.type || "text";
  if (t === "text") {
    if (typeof inner.text !== "string") { mlog.warn(`← SELFSYNC     from ${fromDisp} — text missing, dropped`); return; }
    m.text = inner.text;
  } else if (t === "audio" || t === "image") {
    // stub only — media is transient by design (known-limitations.md), and
    // renderMessages already shows "(not available)" for a media message
    // with no cache entry.
    m.type = t;
    m.mimeType = typeof inner.mimeType === "string" ? inner.mimeType : null;
  } else if (t === "reaction") {
    if (typeof inner.targetId !== "string") { mlog.warn(`← SELFSYNC     from ${fromDisp} — reaction target missing, dropped`); return; }
    m.type = "reaction"; m.targetId = inner.targetId; m.emoji = inner.emoji || null;
    delete m.status;
  } else {
    mlog.debug(`← SELFSYNC     from ${fromDisp} — unsupported inner type=${t}, ignored`);
    return;
  }
  if (typeof inner.deviceId === "string") m.deviceId = inner.deviceId;
  if (Number.isFinite(inner.n)) m.n = inner.n;
  if (typeof inner.ackDeviceId === "string" && Number.isFinite(inner.ackN)) { m.ackDeviceId = inner.ackDeviceId; m.ackN = inner.ackN; }
  // Our own signature, made by whichever of our devices composed it. Kept only
  // if it checks out; a sibling's copy without one is accepted as before (it is
  // authenticated by the decrypt itself), it just can't be forwarded as signed.
  if (typeof inner.sig === "string" && verifyMessageSig({ ...m, ts: inner.ts }, inner.sig, ownSignPublicKey(), peerId)) m.sig = inner.sig;

  // Immutable-content ids (text/audio/image) already on file are left
  // alone — mergeMessages' same-id rule would let this copy's status:"sent"
  // replace a local "delivered", and there's nothing to learn from a
  // duplicate anyway (a targeted copy and a broadcast fallback can both
  // arrive). Reactions are the exception: same id across states, newer ts
  // must win — mergeMessages already does that.
  if (m.type !== "reaction" && peer.messages.some(x => x.id === m.id)) {
    mlog.debug(`← SELFSYNC     from ${fromDisp} — already have ${pid(m.id)}, skipped`);
    return;
  }

  peer.messages = mergeMessages(peer.messages, [m]);
  reconcileDeliveryStatus(peer);
  mlog.info(`← SELFSYNC     from ${fromDisp}  peer=${pid(peerId)}  type=${t}  id=${pid(m.id)}`);
  await saveContacts();
  if (state.currentChat === peerId) renderMessages();
  updateContactPreview();
}

// R1: a receive that advanced a chain must see the session store written even when it
// returns early (hello, duplicate, id conflict, selfsync, ...) — ctx.chainDirty says so.
// The ordinary path writes it itself, earlier and in the right order (after the message
// is saved, before the ack): see receiveMessageInner.
async function receiveMessage(msg) {
  const ctx = { chainDirty: false };
  try { await receiveMessageInner(msg, ctx); }
  finally { if (ctx.chainDirty) await saveX4DHSessions(); }
}

async function receiveMessageInner(msg, ctx) {
  if (!msg.from || !msg.blob || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  // A live-QR introduction is the one packet a non-contact may send us (see LIVE
  // QR). Routed before the contact check; handleQrIntro drops it unless armed.
  if (!contact && msg.blob.intro === 1) { await handleQrIntro(msg); return; }
  if (!contact || contact.blocked) return;
  markOnline(msg.from);
  try {
    let plain, valid, viaX4DH, matchedDeviceId, keyLabel;
    // AAD is built from the envelope AS RECEIVED — a packet retyped, reflected or
    // redirected in transit no longer decrypts (see PACKET ENVELOPE above)
    // R1: the envelope signature is checked FIRST. A chain only advances for a packet that
    // verified (rule 2), so decryptIncomingMessage needs the verdict before it opens anything.
    valid = verifyEnvelope(msg, contact.signPublicKey);
    ({ plain, viaX4DH, theirDeviceId: matchedDeviceId, keyLabel, chainDirty: ctx.chainDirty } = await decryptIncomingMessage(msg, valid));

    // 6.0.0 — the legacy static-static key carries HELLO and nothing else. It is
    // deterministic from the two identity keys, so content under it would be
    // readable by anyone who later obtains either one; a legacy-key packet of any
    // other kind is an old client, or a downgrade attempt by whoever relays it.
    // Dropped before it can touch the device registry, the dedup cache, unread
    // counters or the auto-ack.
    if (!viaX4DH && plain.type !== "hello") {
      mlog.warn(`← MSG          from ${pid(msg.from)} — ${plain.type || "message"} under the legacy key, dropped (hello only since 6.0.0)`);
      return;
    }
    // Belt-and-suspenders consistency check: a successful decrypt under
    // a specific device's X4DH session key means that ciphertext was
    // genuinely produced by whoever holds THAT session's key (AES-GCM's
    // auth tag rules out a wrong-key false positive) — so plain.deviceId,
    // the sender's own claim about which device sent this, should always
    // agree with matchedDeviceId. A mismatch shouldn't be reachable in
    // practice; treated the same as a bad signature (flagged, not
    // dropped) rather than silently trusted, since it would mean
    // something is wrong with session bookkeeping worth a human seeing.
    if (viaX4DH && valid && matchedDeviceId && plain.deviceId && matchedDeviceId !== plain.deviceId) {
      mlog.warn(`← MSG          from ${pid(msg.from)} — decrypted under ${pid(matchedDeviceId)}'s X4DH key but payload claims deviceId=${pid(plain.deviceId)} — mismatch, treating as unverified`);
      valid = false;
    }
    // A VERIFIED message under our current RK1 proves the peer holds RK1 —
    // see "wire-message keys". Only after verification: nothing here may
    // switch our send key on the strength of an unverified packet.
    if (viaX4DH && valid && keyLabel === "current") await confirmX4DHPeerKey(msg.from, matchedDeviceId);

    // 0.6.2 — shape of what is about to become part of the conversation (see
    // MESSAGE IDS AND TIMESTAMPS). Content messages only: a hello's id is never
    // stored, and a selfsync's inner message gets its own checks in handleSelfSync.
    // Runs BEFORE the duplicate guard so a rejected packet can't stamp its window,
    // and before anything below can touch a cache, the device registry's n-gap
    // bookkeeping, unread or the auto-ack.
    if (plain.type !== "hello" && plain.type !== "selfsync") {
      let bad = null;
      if (!isWellFormedMsgId(plain.id)) bad = "malformed message id";
      else if ((plain.type === undefined || plain.type === "text" || plain.type === "system") && typeof plain.text !== "string") bad = "text missing";
      else if (plain.type === "reaction" && !(await reactionIdMatches(msg.from, plain.id, plain.targetId))) bad = "reaction id is not its sender's slot for the target";
      if (bad) {
        mlog.warn(`← MSG          from ${pid(msg.from)} — ${bad}, dropped`);
        return;
      }
    }

    // Duplicate-delivery guard (0.4.9) — a targeted send and the
    // identity-level broadcast fallback are NOT mutually exclusive: a
    // device resolved enough to get its own targeted copy (see
    // resolveDeviceTargets/sendFannedX4DH above) is still a live member
    // of its identity's broadcast set, so it can legitimately receive the
    // SAME message twice — once via deliver_to_endpoint, once via
    // deliver() — whenever any OTHER device of the same contact is
    // unresolved/stale and forces the broadcast fallback too.
    //
    // That overlap was always meant to be harmless — the same
    // "redundant, but merging twice is a no-op" reasoning
    // pushBackupToContacts already documents for its own self-sync
    // targeting. It WAS harmless for the stored result (mergeMessages
    // already dedups by id) but not for the SIDE EFFECTS below: each
    // physical arrival independently bumped the unread counter and
    // fired a fresh RECEIVED auto-ack — and since sendReaction is now
    // itself fanned, two duplicate receives could each spawn two acks,
    // flooding the sender with four.
    //
    // Reuses the exact dedup mechanism already used for the backup/
    // restore handshake family rather than inventing a new one — keyed
    // on (id, ts) together, not id alone, so a genuinely NEWER reaction
    // sharing its stable derived id (see deriveReactionId — the same id
    // deliberately persists across every emoji state) is never mistaken
    // for a stale duplicate of an older one.
    // Keyed on the sender too (0.6.2): id+ts alone let one contact's packet land in
    // the window of — and suppress — a different contact's message with the same id.
    if (plain.id && isDuplicateInbound(`app_message:${msg.from}:${plain.id}:${plain.ts}`)) {
      mlog.debug(`← MSG          from ${pid(msg.from)} — duplicate delivery within ${DEDUP_WINDOW_MS}ms, suppressed`);
      return;
    }

    // deviceId now travels inside the encrypted+signed payload rather than
    // the outer envelope (see notifyMigration-style payloads / protocol.md) —
    // only recorded once the signature is confirmed valid, so a message that
    // fails to decrypt, or one that decrypts but isn't validly signed, can't
    // poison the device registry. This was previously firing unconditionally
    // before decrypt/verify even ran — left over from debugging signature
    // failures early on; tightened now that it's a real trust boundary.
    if (valid && plain.deviceId) recordKnownDevice(msg.from, plain.deviceId, plain.n, plain.endpointId);
    // (packetCache for this message is written below, once its id has cleared
    // incomingIdConflict — a rejected packet must not replace the inspector
    // entry of the message whose id it borrowed.)
    // Relay hint rides inside the signed payload, so it carries the same
    // trust requirement as recordKnownDevice above: only a validly signed
    // message may steer where we send this contact's traffic. A message
    // that decrypts but fails (or lacks) the signature — a relay stripping
    // the outer sig, say — still displays, but its hint is ignored. The
    // ts is clamped to now (see clampRelayTs) so a sender-chosen future
    // timestamp can't pin lastRelaySeen and shut out later genuine notices.
    if (valid && plain.relay?.wss) {
      updateRelay(contact, plain.relay.wss, clampRelayTs(plain.ts || Date.now()));
      if (state.currentChat === msg.from) updateChatRelayInfo(msg.from);
    }
    // Hello: nothing to display, store or ack — its whole effect (the sender's
    // deviceId/endpointId and relay hint, both valid-gated above) has happened.
    if (plain.type === "hello") { await handleHello(msg, plain, valid, viaX4DH); return; }

    // sub-id annotation only once signed+verified — same trust gate as
    // recordKnownDevice just above; an unverified plain.deviceId/endpointId
    // isn't safe to trust even for display, since the outer envelope's
    // deviceId doesn't exist anymore (it moved inside the signed payload).
    const fromDisp = valid ? pid(msg.from, { deviceId: plain.deviceId, endpointId: plain.endpointId }) : pid(msg.from);
    mlog.info(`← MSG          from ${fromDisp}  sig:${valid ? "✓" : "✗"}  key:${viaX4DH ? "x4dh" : "legacy"}`);

    // Self-sync copies of OUR OWN outgoing messages from a sibling device —
    // a completely different destination than an ordinary message, so it
    // branches off here, before any of the contact-conversation handling
    // below (unread, auto-ack, msgObj construction) could apply to it.
    if (plain.type === "selfsync") {
      await handleSelfSync(msg, plain, valid);
      return;
    }

    // ts is clamped to our clock + skew (clampMsgTs): it decides which copy wins a
    // reaction's collide-and-replace and where the message sorts, and the sender
    // chooses it.
    const msgObj = { id: plain.id, from: msg.from, ts: clampMsgTs(plain.ts), valid };
    // persist the sender's per-device send counter locally too, not just
    // in the wire payload — needed both for the gap/"missing" display
    // (recordKnownDevice above only tracks it on the registry side) and
    // as a durable record of what n's we actually have stored per contact.
    if (plain.n != null) msgObj.n = plain.n;
    // also stamp which device sent it — needed by reconcileMissingDevices
    // below to attribute a stored n to the right device's `missing` list,
    // not just "some device of this contact's."
    if (plain.deviceId) msgObj.deviceId = plain.deviceId;
    // causal-ordering pointer (getAckPointer) — carried straight through
    // from the sender's payload onto our stored copy, same "just persist
    // whatever's there" treatment as n/deviceId above. Consumed later by
    // mergeMessages to splice this message directly after whatever it's
    // acknowledging, instead of trusting ts alone.
    if (plain.ackDeviceId) msgObj.ackDeviceId = plain.ackDeviceId;
    if (plain.ackN != null) msgObj.ackN = plain.ackN;

    // The media caches are written further down, AFTER the id has cleared
    // incomingIdConflict — they are keyed by id alone, so writing them here
    // would let a colliding packet swap the audio/image of a message already on file.
    if (plain.type === "audio") {
      msgObj.type = "audio"; msgObj.mimeType = plain.mimeType;
    } else if (plain.type === "image") {
      msgObj.type = "image"; msgObj.mimeType = plain.mimeType;
    } else if (plain.type === "reaction") {
      msgObj.type = "reaction"; msgObj.targetId = plain.targetId; msgObj.emoji = plain.emoji || null;
      mlog.info(`← REACTION     from ${valid ? pid(msg.from, { deviceId: plain.deviceId, endpointId: plain.endpointId }) : pid(msg.from)}  target=${pid(plain.targetId)}  emoji=${plain.emoji || "nil"}`);
    } else if (plain.type === "system") {
      msgObj.type = "system"; msgObj.kind = plain.kind || null; msgObj.text = plain.text;
      mlog.info(`← SYSTEM_MSG   from ${pid(msg.from)}  kind=${plain.kind || "?"}  "${(plain.text||"").slice(0,60)}"`);
    } else {
      msgObj.text = plain.text;
      mlog.debug(`MSG content: "${(plain.text||"").slice(0,40)}${(plain.text||"").length>40?"…":""}"  id=${plain.id}`);
    }

    // Per-message signature (see PER-MESSAGE SIGNATURES): keep the SENDER's
    // signature on our copy, but only a verified one, so that a later sync can
    // hand it back to them. A missing one (older client) is simply not stored —
    // the envelope above is what authenticated this delivery. Verified against
    // the ts as sent: if clampMsgTs moved it, the stored copy can no longer
    // match what was signed, so it is stored without one.
    if (typeof plain.sig === "string") {
      if (msgObj.ts !== plain.ts) mlog.debug(`← MSG          from ${pid(msg.from)}  id=${pid(plain.id)} — ts clamped, signature not kept`);
      else if (verifyMessageSig({ ...msgObj, ts: plain.ts }, plain.sig, contact.signPublicKey, state.publicId)) msgObj.sig = plain.sig;
      else mlog.warn(`← MSG          from ${pid(msg.from)}  id=${pid(plain.id)} — inner message signature invalid, not kept`);
    }

    // 0.6.2 — may this id be (re)used here at all? Anything but a same-sender
    // reaction replacing its own earlier state is refused: another party's id, a
    // different type, changed content, or an exact redelivery. Everything with a
    // side effect — caches, merge, unread, auto-ack — comes after this line.
    const conflict = incomingIdConflict(contact, msgObj);
    if (conflict) {
      const line = `← MSG          from ${pid(msg.from)}  id=${pid(plain.id)} — ${conflict.reason}, dropped`;
      if (conflict.loud) mlog.warn(line); else mlog.debug(line);
      // An exact redelivery still gets its delivery ack, as it always did: the copy on
      // file may have arrived by another route (SYNC, a sibling) before this live one,
      // and the sender's "sent" only flips to "delivered" on our ack. Nothing else
      // happens — no merge, no cache write, no unread bump. A refused collision
      // (loud) gets nothing: never ack an id we are rejecting.
      if (!conflict.loud && valid && msg.from !== state.publicId && msgObj.type !== "reaction") {
        sendReaction(plain.id, null, msg.from, true);
      }
      return;
    }
    packetCache[plain.id] = { envelope: msg, payload: plain };
    if (plain.type === "audio" || plain.type === "image") {
      const encBlob = await encryptObject(state.encKey, { data: plain.data, mimeType: plain.mimeType });
      (plain.type === "audio" ? audioCache : imageCache)[plain.id] = { encBlob, mimeType: plain.mimeType };
    }

    // ── merge + reconcile happens BEFORE any ack is sent — see below ──
    if (msgObj.type === "reaction") {
      contact.messages = mergeMessages(contact.messages, [msgObj]);
      // Any reaction — including our own auto-ack below, which is itself
      // a reaction with emoji:null — targeting a message WE sent proves
      // the other side decrypted it. A genuine "they cleared their
      // reaction" is indistinguishable on the wire and implies the exact
      // same thing, so no special-casing is needed. reconcileDeliveryStatus
      // (shared with every other merge site — see its own doc comment)
      // does this flip now instead of a one-off inline check here.
      reconcileDeliveryStatus(contact);
      reconcileMissingDevices(contact);
    } else {
      contact.messages = mergeMessages(contact.messages, [msgObj]);
      if (state.currentChat !== msg.from) {
        state.unread[msg.from] = (state.unread[msg.from] || 0) + 1;
      }
    }

    // Durability point — everything above this line is in-memory only.
    // The auto-ack below deliberately waits until AFTER this completes,
    // so RECEIVED means "I actually have this on disk," not "I decrypted
    // this and I'm about to try to save it." Previously the ack fired
    // inline above, before this await — a tab/app killed between the ack
    // leaving the socket and this write completing could show the sender
    // ✔️✔️ delivered for a message the recipient never actually persisted.
    await saveContacts();
    saveContactsBackup();
    // R1: the message is on disk — NOW record the consumed chain key (see the PERSISTENCE
    // CONTRACT), and only then ack. A key deleted before its message was saved would turn a
    // crash into a lost message; this order turns it into a re-delivery.
    if (ctx.chainDirty) { await saveX4DHSessions(); ctx.chainDirty = false; }

    // Auto-ack — reuses the existing reaction channel (emoji:null) rather
    // than a new packet type. Only for a message that both decrypted AND
    // verified: an ack should mean "a real device confirmed this," not
    // just "something decryptable arrived." Never fires on our own
    // self-targeted traffic (msg.from === state.publicId) — there's no
    // delivery concept to signal to ourselves. Deliberately NOT gated on
    // state.currentChat — this must go to msg.from regardless of which
    // chat happens to be open. Never fires for an incoming reaction
    // itself — no meta-acking.
    if (msgObj.type !== "reaction" && valid && msg.from !== state.publicId) {
      sendReaction(plain.id, null, msg.from, true);
    }

    if (state.currentChat === msg.from) renderMessages();
    updateContactPreview();
  } catch(e) {
    if (e && e.quiet) { mlog.debug(`← MSG          from ${pid(msg.from)} — ${e.message}`); return; }   // a replay: nothing to report
    console.warn("message decrypt failed", e);
    mlog.err(`← MSG          from ${pid(msg.from)} — decrypt failed`);
  }
}

/* ══════════════════════════════════════════
   MIGRATE — receive side
   Packet: { type: "app:migrate", from, to, blob: encrypted{ newRelay, ts }, sig }
   Decryption is identical to a regular message — always state.encKey,
   regardless of sender, since this scheme is symmetric (a contact who
   has your shareableKey already holds the same key you decrypt with).
   Deliberately OUT OF SCOPE for the X4DH wire-key pass — app:migrate is
   never device-targeted by protocol design (see server.py/protocol.md),
   so there is no single device pair to derive an X4DH key against;
   this stays on the legacy identity-level key permanently, not just for
   now. Signature is verified the same way receiveMessage does it — this
   packet redirects routing, so unlike most other packet types it must
   NOT be trusted on decryption success alone. The relay is untrusted
   infrastructure; cryptographic proof is the only trust boundary.
   The two branches below only diverge in what happens AFTER decrypt:
     - from a contact  → same passive learning already used for relay
       info embedded in regular messages, just arriving as its own
       dedicated, overwrite-buffered packet instead.
     - from self        → another of our own devices migrated (or
       replanted a breadcrumb). Adopt silently — no notify packets, no
       ceremony, just follow. Also replants a breadcrumb at the relay we
       ourselves are leaving behind, so a straggler device even further
       behind than us can still find the trail.
══════════════════════════════════════════ */
async function handleMigrate(msg) {
  // never device-targeted (server.py drops a compound `to` for this type too) — bare identity only
  if (!msg.from || !msg.blob || msg.to !== state.publicId) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  markOnline(msg.from);

  let plain;
  try {
    plain = await decryptMessage(msg.blob, contact.encKey, envelopeAad(msg.type, msg.from, msg.to));
  } catch(e) {
    mlog.warn(`← MIGRATE      from ${pid(msg.from)} — decrypt failed`);
    return;
  }

  const sigValid = verifyEnvelope(msg, contact.signPublicKey);
  if (!sigValid) {
    mlog.warn(`← MIGRATE      from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }

  if (!plain.newRelay) {
    mlog.warn(`← MIGRATE      from ${pid(msg.from)} — missing newRelay, dropped`);
    return;
  }

  if (msg.from === state.publicId) {
    // Same timestamp-guarded adoption as every other relay update in this
    // app (updateRelay) — an out-of-order or stale-buffered copy can't
    // regress us, regardless of which device sent it or when it arrives.
    const me        = state.contacts[state.publicId];
    const beforeUrl = me.lastRelay;
    // ts clamped to now (clampRelayTs): a migrate notice is signed, but its
    // ts is still sender-chosen, and a future one would pin lastRelaySeen
    // and make every genuine later notice "not newer". The breadcrumb
    // replant below deliberately keeps the ORIGINAL plain.ts — it must not
    // manufacture freshness, and the clamp only ever lowers a ts.
    updateRelay(me, plain.newRelay, clampRelayTs(plain.ts));
    if (me.lastRelay !== beforeUrl) {
      mlog.info(`← MIGRATE      from self — following to ${plain.newRelay}`);
      me.prevRelay     = beforeUrl;
      me.prevRelaySeen = Date.now();
      await saveContacts();
      renderContactList();
      rebootSignal();
      // Replant a fresh breadcrumb at the relay we're leaving behind
      // (beforeUrl), pointing at the same fact we just adopted — same
      // newRelay, same ts. Reusing plain.ts rather than Date.now() means
      // relaying this doesn't manufacture new freshness; it's still the
      // same historical fact, just left somewhere a straggler device can
      // still find it. No contact relationship applies to ourselves, so
      // this has to go by explicit URL.
      if (beforeUrl) {
        try {
          const breadcrumbObj = await sealEnvelope("app:migrate", state.publicId, state.publicId, me.encKey, { newRelay: plain.newRelay, ts: plain.ts });
          const sent = sendViaRelayUrl(beforeUrl, breadcrumbObj);
          mlog.info(`→ MIGRATE      breadcrumb replanted @ ${beforeUrl}  sent=${sent}`);
        } catch(e) {
          mlog.warn(`→ MIGRATE      breadcrumb replant failed: ${e.message}`);
        }
      }
    } else {
      mlog.debug(`← MIGRATE      from self — ${plain.newRelay} not newer, ignored`);
    }
  } else {
    const before = contact.lastRelay;
    updateRelay(contact, plain.newRelay, clampRelayTs(plain.ts));   // clamp: see the self branch above
    if (contact.lastRelay !== before) {
      mlog.info(`← MIGRATE      from ${pid(msg.from)} — relay updated to ${plain.newRelay}`);
      await saveContacts();
      if (state.currentChat === msg.from) updateChatRelayInfo(msg.from);
    } else {
      mlog.debug(`← MIGRATE      from ${pid(msg.from)} — ${plain.newRelay} not newer, ignored`);
    }
  }
}
/* ══════════════════════════════════════════
   BURN NOTICE — receive side
   Packet: { type: "app:burn", from, to, ts, sig } — SIGN-ONLY, no blob.
   sig covers { type, from, to, ts } (same convention as session:propose/
   ack). The only payload was ever a timestamp: nothing secret, so the
   pairwise-key blob it used to ride in added nothing the signature doesn't
   already give — authenticity, and (type/from/to inside the signature) no
   retyping, redirecting or reflecting by the relay. Burn no longer touches
   the legacy static-static key at all. Never device-targeted by protocol
   design (same reasoning as app:migrate above), so no X4DH wire key applies.
   Signature verification is NOT optional here, same rule as app:migrate
   and the call:* group: this packet drives an irreversible action, so
   an unsigned or invalid one is dropped outright rather than flagged
   and shown. A burn in the old blob format cannot verify against this
   field set and is dropped — hard cutover, as with the other envelope changes.
 
   Two branches:
     - from self        → another of our own devices burned (or we
       burned from elsewhere and this is reaching a second session).
       Wipe THIS device too — no ceremony, no notify-back, just follow,
       same "adopt silently" spirit as migrate's self branch.
     - from a contact    → they burned; convert to block on our side.
       Already-blocked contact → no-op, nothing left to do.
══════════════════════════════════════════ */
async function handleBurn(msg) {
  if (!msg.from || !msg.sig || !Number.isFinite(msg.ts)) {
    if (msg.blob) mlog.warn(`← BURN         from ${pid(msg.from)} — legacy blob-format burn, dropped`);
    return;
  }
 
  // never device-targeted — bare identity only (same rule as migrate)
  if (msg.to !== state.publicId) {
    mlog.warn(`← BURN         from ${pid(msg.from)} — not addressed to our bare identity, dropped`);
    return;
  }
  const isSelf  = msg.from === state.publicId;
  const contact = state.contacts[msg.from];   // for self this is the "me" contact
  if (!contact) return;   // unknown sender, nothing to act on
 
  // type/from/to/ts are all inside the signature (verifyBurnPacket), so the
  // relay can't retype another packet into a burn, redirect one, or reflect
  // one back at its sender (the bare-`to` check above fails for a reflection).
  if (!verifyBurnPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← BURN         from ${pid(msg.from)} — signature missing or invalid, dropped`);
    return;
  }
 
  if (isSelf) {
    mlog.warn(`← BURN         from self — self-destruct triggered`);
    selfDestruct();
    return;
  }
 
  if (contact.blocked) {
    mlog.debug(`← BURN         from ${pid(msg.from)} — already blocked, no-op`);
    return;
  }
 
  mlog.warn(`← BURN         from ${pid(msg.from)} — converting to block`);
  burnBlockContact(msg.from);
}
 
/* Burn→block conversion. Reuses the existing manual-block wipe
   (messages, peerBackups) but additionally drops any stored peer
   token — deliberately NOT done on a manual block (see contactAction
   "block" below), since manual block is a softer, reversible-in-spirit
   action while burn is explicitly saying "treat this identity as gone
   for good." blockReason is local-only UI metadata — never a security
   boundary, just lets the edit-contact pane say WHY something is blocked
   instead of a bare yes/no. */
async function burnBlockContact(id) {
  const contact = state.contacts[id];
  if (!contact) return;
  contact.blocked         = true;
  contact.blockReason     = "burned";
  contact.lastStateChange = Date.now();
  contact.messages        = [];
  if (state.peerBackups[id]) {
    delete state.peerBackups[id];
    savePeerBackups();
  }
  if (state.peerTokens[id]) {
    delete state.peerTokens[id];
    savePeerTokens();
  }
  await saveContacts();
  mlog.info(`BURN       wiped messages/backup/token, blocked  id=${pid(id)}`);
  renderContactList();
  if (state.currentChat === id) {
    document.getElementById("blockToggleBtn").textContent = "UNBLOCK";
  }
}
 
/* ══════════════════════════════════════════
   SELF-DESTRUCT
   Not cryptographic revocation — can't be. Identity is deterministic
   from (username, passphrase); anyone who still knows the credentials
   can log back in and re-derive the exact same keys. This is purely a
   local wipe + social signal (the burn notices already sent to
   contacts convert them to block on their end). Said plainly here and
   in protocol.md rather than implying otherwise.
 
   Clears every identity-scoped storage key — contacts, peer backups,
   peer tokens, device registry, AND the device seed itself, so this
   device can't quietly re-announce its old deviceId if the same
   credentials are ever used here again. Nothing is kept anywhere
   (deliberately — see chat discussion: a "this identity was burned
   here" notice was considered and dropped, since credentials are
   credentials and we can't actually stop a re-login anyway, only
   pretend to). X4DH session state (rootKeys, retry bookkeeping) lives
   under X4DH_SESSION_KEY, wiped here same as everything else — the
   in-memory auxKeyCache/x4dhRetired/x4dhChainStrikes simply become garbage on reload, nothing
   extra needed for it.
══════════════════════════════════════════ */
function selfDestruct() {
  // FIRST, before any key is removed: from here on no save may write anything
  // back — saves already in flight finish their async encrypt, see this flag
  // and discard (see PERSISTENCE HALT). Without it the removals below were only
  // a suggestion: a contacts/session save started a moment earlier, or one
  // triggered by a packet arriving during the 300ms before the reload, could
  // recreate the very data this function exists to remove.
  persistenceHalted = true;
  forgetRemembered();
  // the four current entries (and any quarantined copy of them) ...
  Object.values(state.loc || {}).forEach(k => { localStorage.removeItem(k); localStorage.removeItem(k + UNREADABLE_SUFFIX); });
  // ... the legacy keys, in case a migration never got to run on this device ...
  const suffix = "_" + state.publicId;
  [STORAGE_KEY, PEER_BACKUP_KEY, PEER_TOKEN_KEY, DEVICE_REGISTRY_KEY, DEVICE_KEY_STORAGE, X4DH_SESSION_KEY, SEND_COUNTER_KEY, PUSH_PREF_KEY]
    .forEach(key => { localStorage.removeItem(key + suffix); localStorage.removeItem(key + suffix + UNREADABLE_SUFFIX); });
  // ... and the only plaintext there is: the theme (last shown + the legacy per-identity key).
  localStorage.removeItem("meshchat-theme");
  localStorage.removeItem(LEGACY_THEME_PREFIX + state.publicId);
 
  mlog.warn("BURN       self-destruct — all local identity data wiped, reloading");
  try { state.ws?.close(1000, "burned"); } catch(e) {}
 
  // hard reset — reload lands back on the login screen with nothing to
  // restore from, same as a genuinely fresh browser profile.
  setTimeout(() => location.reload(), 300);
}

/* ══════════════════════════════════════════
   MIGRATE — send side
   Dispatched once, at commit time, by the MIGRATE panel's commit handler.
   Two kinds of recipients:
     - every non-self, non-blocked contact, addressed normally via
       sendToRelay (their lastRelay) with the usual sendSignal fallback —
       no different from how a regular message picks its route.
     - ourselves, at the relay we're leaving behind, in case another of
       our own devices is still parked there. No contact relationship
       applies to our own identity, so this one has to go by explicit
       URL (sendViaRelayUrl) — and deliberately has no signal fallback,
       since "couldn't reach the old relay" has no salvageable fallback
       destination the way a contact's unreachable relay does.
══════════════════════════════════════════ */
// Resolves true once the main signal socket is open AND authenticated, false
// after timeoutMs. Needed right after rebootSignal(), when the new socket is
// still connecting and sendSignal() would silently drop the packet.
function whenSignalReady(timeoutMs = SIGNAL_READY_TIMEOUT_MS) {
  return new Promise(resolve => {
    const t0 = Date.now();
    (function check() {
      if (state.ws?.readyState === WebSocket.OPEN && authState.step === "done") return resolve(true);
      if (Date.now() - t0 >= timeoutMs) return resolve(false);
      setTimeout(check, SIGNAL_READY_POLL_MS);
    })();
  });
}

async function notifyMigration(newRelay, ts, oldRelay) {
  const payload = { newRelay, ts };
  // Started once, awaited only by contacts that need the signal fallback, so
  // notices going over their own relay connections aren't held up.
  const signalReady = whenSignalReady();

  for (const id of Object.keys(state.contacts)) {
    if (id === state.publicId) continue;
    const contact = state.contacts[id];
    if (!contact?.encKey || contact.blocked) continue;
    try {
      const migMsgObj = await sealEnvelope("app:migrate", state.publicId, id, contact.encKey, payload);
      const viaRelay  = sendToRelay(id, migMsgObj, true);
      if (!viaRelay) {
        if (!(await signalReady)) {
          mlog.warn(`→ MIGRATE      to   ${pid(id)} — NOT sent, new relay not ready`);
          continue;
        }
        sendSignal(migMsgObj);
      }
      mlog.info(`→ MIGRATE      to   ${pid(id)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
    } catch(e) {
      mlog.warn(`→ MIGRATE      to   ${pid(id)} — encrypt failed: ${e.message}`);
    }
  }

  if (oldRelay) {
    const me = state.contacts[state.publicId];
    try {
      const selfMsgObj = await sealEnvelope("app:migrate", state.publicId, state.publicId, me.encKey, payload);
      const sent = sendViaRelayUrl(oldRelay, selfMsgObj);
      mlog.info(`→ MIGRATE      to self @ old relay ${oldRelay}  sent=${sent}`);
    } catch(e) {
      mlog.warn(`→ MIGRATE      to self @ old relay — encrypt failed: ${e.message}`);
    }

    // Best-effort push cleanup at the relay being left behind. A
    // subscription registered under the OLD relay's VAPID key is already
    // cryptographically dead the moment we leave — no push sent through
    // it will ever verify — but nothing removes the file there on its
    // own, so this proactively asks. No encryption/signing needed, same
    // trust tier as sync:* — reuses the same connection queued for the
    // app:migrate breadcrumb just above (getOrOpenRelayConn dedups by
    // hostname), so this either flushes alongside it or not at all.
    if (loadPushPref()) {
      const sentUnsub = sendViaRelayUrl(oldRelay, {
        type: "sig:push_unsubscribe", from: state.publicId, endpointId: state.endpointId,
      });
      mlog.info(`→ PUSH_UNSUB   old relay ${oldRelay}  sent=${sentUnsub}`);
    }
  }
}

/* ══════════════════════════════════════════
   BURN NOTICE — send side
   Two kinds of recipients, same split as notifyMigration:
     - every non-self, non-blocked contact — normal sendToRelay/
       sendSignal routing, no different from any other message.
     - ourselves — but unlike migrate there's no "old relay" to also
       reach; this isn't a routing change, so a single sendSignal
       (same self-targeted pattern the retired pushMiniBackup used for
       packets) is sufficient. It lands on whatever relay our "me"
       contact currently points to, live-delivered to any other
       connected session of ours and durably buffered there for
       offline ones. A self-device parked at a genuinely different/
       stale relay won't see it until it next syncs there — same
       known limitation migrate already has, not solved here either.
══════════════════════════════════════════ */
// Sign-only packet (see handleBurn). `to` is always bare. Built in ONE place
// so the signed field set and order can't drift between sender and receiver.
function burnSignedBody(type, from, to, ts) { return { type, from, to, ts }; }
function buildBurnPacket(to, ts) {
  const body = burnSignedBody("app:burn", state.publicId, to, ts);
  return { ...body, sig: signBlob(body) };
}
function verifyBurnPacket(msg, contactSignPublicKey) {
  if (!msg.sig || !contactSignPublicKey) return false;
  return verifyBlob(burnSignedBody(msg.type, msg.from, msg.to, msg.ts), msg.sig, contactSignPublicKey);
}

async function notifyBurn(ts) {
  // No encKey gate any more: the packet is sign-only, so a contact we hold no
  // pairwise key for can still be told.
  for (const id of Object.keys(state.contacts)) {
    if (id === state.publicId) continue;
    const contact = state.contacts[id];
    if (!contact || contact.blocked) continue;
    try {
      const burnMsgObj = buildBurnPacket(id, ts);
      const viaRelay    = sendToRelay(id, burnMsgObj, true);
      if (!viaRelay) sendSignal(burnMsgObj);
      mlog.info(`→ BURN         to   ${pid(id)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
    } catch(e) {
      mlog.warn(`→ BURN         to   ${pid(id)} — send failed: ${e.message}`);
    }
  }
 
  try {
    sendSignal(buildBurnPacket(state.publicId, ts));
    mlog.info(`→ BURN         to self`);
  } catch(e) {
    mlog.warn(`→ BURN         to self — send failed: ${e.message}`);
  }
}
 
/* Called from the confirm modal (see GUI section below), after the
   type-to-confirm + "ARE YOU SURE?!" gates have both been cleared.
   Notifies everyone FIRST, then wipes ourselves — same ordering
   principle as commitMigration (announce, then act locally) so
   contacts/other-devices are told before the identity that's
   telling them ceases to exist. */
async function commitBurn() {
  const ts = Date.now();
  mlog.warn(`BURN       committing — notifying contacts and self, then wiping this device`);
  await notifyBurn(ts);
  // brief pause so the outbound sends above have a chance to leave the
  // socket before selfDestruct() closes it out from under them.
  await new Promise(r => setTimeout(r, 400));
  selfDestruct();
}

/* ══════════════════════════════════════════
   SELF-SYNC — send side (replaces pushMiniBackup)
   Problem it solves: a message composed on device A never reaches our other
   devices — contacts fan THEIR messages to every device of ours, but our own
   outgoing ones only ever existed on the sending device. An offline sibling
   coming back online therefore got half the conversation.

   The old fix (pushMiniBackup) rode the backup path: a slice of the last
   messages, encrypted under the passphrase-derived backup key, unsigned,
   and — since 0.5.0 — buffered at the relay. That was the wrong channel:
   the backup path is a live handshake (offer/accept/push, wrap ephemerals
   that live 60s in memory), and buffering a wrapped push made stale copies
   surface on reconnect with no ephemeral left to unwrap them.

   This instead uses the ordinary per-device fanout (sendFannedX4DH) to our
   OWN identity: one small app:message per outgoing message/reaction,
   payload type "selfsync" wrapping the message plus the target contact id.
   What that buys over the mini backup:
     - per-sibling X4DH session keys instead of the static backup key
     - an Ed25519 signature — self-sync backup traffic carries none
     - per-endpoint offline buffers: each known sibling gets its OWN copy
       queued at the relay. An identity-level buffered packet is consumed by
       whichever device reconnects first, so two offline siblings could not
       both get it — that is exactly what per-endpoint targeting fixes.

   SESSION-ONLY. The mirrored copy carries message text, so it goes ONLY to
   siblings we hold an X4DH session with (as is ALL fanout since 6.0.0):
   no legacy static-static self key, and no identity-level broadcast
   fallback (which could only ever be legacy-keyed). Same rule the full
   self-backup push has followed since 0.5.5. Receive side is unchanged —
   handleSelfSync still accepts whatever key decrypts.
   Known limits (accepted, the periodic full self-backup is the repair layer):
     - a sibling with no X4DH session yet — including one with no known
       endpointId, or stale >7d with no session — does NOT get the mirrored
       message. It is skipped, not downgraded to the legacy key; the next
       full self-backup push (which also needs a session) repairs it once
       one exists. A session bootstraps from ordinary traffic and from the
       self-backup hello, so this window is the first stretch after a new
       device appears.
     - a sibling we have never heard from is not synced to at all: with
       nothing known there is no one to address. It gets discovered through
       the self-backup handshake / its own traffic, and later sends target it.
   Server side: a self-addressed app:message never triggers a push (see
   route_or_buffer in server.py) — waking a sibling to say "check the app"
   about our own message would be noise.

   Media goes as a stub (id/type/mimeType), never the payload — it would
   multiply upload size by the number of siblings, and media is transient
   anyway. Call notices are not mirrored (system record of an attempt, not
   conversation content).

   `stored` is the locally stored message object; local-only fields
   (status, valid, ackTrusted) never go on the wire — fields are copied
   explicitly, not spread. Fire-and-forget: callers don't await it and a
   failure only logs.
══════════════════════════════════════════ */
async function sendSelfSync(peerId, stored) {
  if (!state.publicId || !peerId || peerId === state.publicId || !stored?.id) return;   // self chat already fans to siblings as a plain message
  const peer = state.contacts[peerId];
  if (!peer || peer.blocked) return;

  const { knownCount } = resolveDeviceTargets(state.publicId);
  if (knownCount === 0) {
    mlog.debug(`SELFSYNC   no sibling device known yet — skipped  id=${pid(stored.id)}`);
    return;
  }

  const inner = { id: stored.id, type: stored.type || "text", ts: stored.ts };
  if (inner.type === "text")                         inner.text = stored.text;
  else if (inner.type === "audio" || inner.type === "image") inner.mimeType = stored.mimeType || null;
  else if (inner.type === "reaction")                { inner.targetId = stored.targetId; inner.emoji = stored.emoji ?? null; }
  else return;
  if (stored.sig) inner.sig = stored.sig;
  if (stored.deviceId) inner.deviceId = stored.deviceId;
  if (stored.n != null) inner.n = stored.n;
  if (stored.ackDeviceId && stored.ackN != null) { inner.ackDeviceId = stored.ackDeviceId; inner.ackN = stored.ackN; }

  try {
    const me    = state.contacts[state.publicId];
    const relay = me?.lastRelay ? { wss: me.lastRelay } : undefined;
    // Deterministic outer id (and the inner ts): a retry or a second
    // delivery path of the SAME copy hits receiveMessage's
    // (id, ts) duplicate guard instead of being processed twice. A
    // reaction whose state changed has a new ts, so it is never mistaken
    // for a stale duplicate of the old one.
    const payload = { id: `ss:${stored.id}`, type: "selfsync", peerId, msg: inner, ts: stored.ts,
                      deviceId: state.deviceId, endpointId: state.endpointId, ...(relay ? { relay } : {}) };
    const fanned = await sendFannedX4DH(state.publicId, payload);
    if (fanned.x4dhCount === 0) {
      // Nothing went out: every known sibling lacks a session (or none is
      // targetable). Not an error — see SESSION-ONLY above.
      mlog.debug(`SELFSYNC   no sibling with an X4DH session — skipped  id=${pid(stored.id)}  (${fanned.awaitingSession} without a send-ready session)`);
      return;
    }
    mlog.info(`→ SELFSYNC     peer=${pid(peerId)}  type=${inner.type}  ${fanned.x4dhCount} x4dh${fanned.awaitingSession ? `, ${fanned.awaitingSession} skipped (no send-ready session)` : ""}${!fanned.sent ? " — nowhere, no open socket" : ""}`);
  } catch(e) {
    mlog.warn(`→ SELFSYNC     peer=${pid(peerId)} — send failed: ${e.message}`);
  }
}

async function sendMessage() {
  const input = document.getElementById("chatInput");
  const text  = input.value.trim();
  if (!state.currentChat) return;
  const peerId = state.currentChat;   // the chat may be switched while we await
  const contact = state.contacts[peerId];
  if (!contact?.encKey) return;
  const image = takeAttachment(peerId);   // pasted image waiting above the input, if any
  if (!text && !image) return;
  input.value = "";   // now, not after the send: by then the box may hold another chat's draft
  // image and text go out as two separate messages, image first
  if (image) {
    try { await sendImageMessage(image, peerId); }
    catch(e) { mlog.err(`→ IMAGE        to   ${pid(peerId)} — send failed: ${e.message}`); }
  }
  if (!text) return;
  const ts = Date.now(), id = crypto.randomUUID();
  const fromId = state.publicId;
  const sig = signMessage({ id, from: fromId, ts, text }, peerId);

  // status is purely client-side optimism — "did this packet genuinely
  // leave the device" (a live relay connection, or the main signal socket
  // being open), NOT a relay/recipient acknowledgement. There's no
  // round-trip to the relay for this; see the delivered/✔️✔️ path below,
  // which is the real recipient-confirmed signal (an auto-ack reaction).
  let status = "failed";
  let sentN  = null;
  let ackPointer = {};
  try {
    const me     = state.contacts[state.publicId];
    const relay  = me?.lastRelay ? { wss: me.lastRelay } : undefined;
    sentN = nextSendCounter(peerId);
    ackPointer = getAckPointer(peerId) || {};
    const payload = { id, text, ts, ...(sig ? { sig } : {}), deviceId: state.deviceId, endpointId: state.endpointId, n: sentN, ...ackPointer, ...(relay ? { relay } : {}) };

    const res = await sendContent(peerId, payload, { label: "MSG" });
    packetCache[id] = { envelope: res.fanned?.envelopes[0] || null, payload };
    status = res.outcome;   // "waiting" = held until a session is ready (see HELD OUTBOX)
    if (res.fanned) mlog.info(`→ MSG          to   ${pid(peerId)}  ${fanSummary(res.fanned)}`);
    mlog.debug(`MSG content: "${text.slice(0,40)}${text.length>40?"…":""}"  id=${id}`);
  } catch(e) {
    mlog.err(`→ MSG          to   ${pid(peerId)} — send failed: ${e.message}`);
  }

  const stored = { id, from: fromId, text, ts, ...(sig ? { sig } : {}), valid: true, status, deviceId: state.deviceId, n: sentN, ...ackPointer };
  contact.messages = mergeMessages(contact.messages, [stored]);
  await saveContacts();
  renderMessages();
  updateContactPreview();   // sidebar preview otherwise only ever updates on incoming traffic
  if (status === "sent") sendSelfSync(contact.publicId, stored);   // mirror to our other devices — see sendSelfSync (a held message mirrors when it is really sent)
}

/* ══════════════════════════════════════════
   REACTIONS
   Stable ID: SHA-256("reaction:" + myId + ":" + targetMsgId)
   so mergeMessages naturally replaces, never duplicates.
   emoji: ":)" | ":(" | null  (null = cleared)
══════════════════════════════════════════ */
// isAuto — true only for the RECEIVED auto-ack fired from receiveMessage.
// A user's own emoji pick (or manual clear) is mirrored to sibling devices
// via sendSelfSync; the auto-ack is NOT — every sibling receives the
// original message from the contact itself and acks it on its own, so
// mirroring acks would just be noise.
async function sendReaction(targetMsgId, emoji, contactId = state.currentChat, isAuto = false) {
  if (!contactId) return;
  const contact = state.contacts[contactId];
  if (!contact?.encKey) return;

  const id  = await deriveReactionId(state.publicId, targetMsgId);
  const ts  = Date.now();
  const sig = signMessage({ id, from: state.publicId, type: "reaction", targetId: targetMsgId, emoji, ts }, contactId);
  const me    = state.contacts[state.publicId];
  const relay = me?.lastRelay ? { wss: me.lastRelay } : undefined;
  const payload = { id, type: "reaction", targetId: targetMsgId, emoji, ts, ...(sig ? { sig } : {}), deviceId: state.deviceId, endpointId: state.endpointId, ...(relay ? { relay } : {}) };

  const fanned = await sendFannedX4DH(contactId, payload);
  const msgObj = { id, from: state.publicId, type: "reaction", targetId: targetMsgId, emoji, ts, ...(sig ? { sig } : {}), valid: true, deviceId: state.deviceId };
  contact.messages = mergeMessages(contact.messages, [msgObj]);
  if (!isAuto) sendSelfSync(contactId, msgObj);
  // Fanned deliberately, same as the other send paths — a RECEIVED
  // auto-ack (emoji:null) reaching only ONE of the sender's own devices
  // would leave their OTHER devices stuck showing "sent" (✔️) forever for
  // a message that genuinely was delivered, since nothing else would
  // ever flip that status on those devices. A real emoji pick gets the
  // same treatment for consistency.
  mlog.info(`→ REACTION     to   ${pid(contactId)}  target=${pid(targetMsgId)}  emoji=${emoji || "nil"}  ${fanSummary(fanned)}`);
  await saveContacts();
  // only the currently-open chat needs a re-render — an auto-ack fired
  // for some other contact shouldn't repaint whatever chat is on screen
  if (state.currentChat === contactId) renderMessages();
}

/* ══════════════════════════════════════════
   CALLING — wire packets
   call:invite / call:claim / call:cancel / call:end
   Not encrypted — from/to are already visible on the wire for every
   packet type, and there's no payload here worth hiding. Still signed
   mandatorily, same as app:migrate: these drive UI/state transitions
   (ringing, negotiating) rather than just being displayed with a
   warning, so an unsigned/invalid packet is dropped outright.
   callId ties every packet to one call attempt. Dedup / staleness
   rejection lives HERE, not in statemachine.js — by the time
   transition() is called, the "is this for the call in flight, or from
   one of our own devices, or stale" question has already been resolved.

   call:offer/answer/ice DO carry an encrypted blob (SDP/ICE), but this
   is deliberately OUT OF SCOPE for the X4DH wire-key pass — rtcConns is
   keyed by contactId, not deviceId (a call target isn't currently
   device-aware the way ordinary messages are), so there's no single
   device pair to derive a key against here yet. Stays on the legacy
   identity-level key; folding calls into per-device keying is its own
   follow-on scope (see the earlier design discussion).
══════════════════════════════════════════ */

function signCallPacket(obj) {
  const { type, from, to, callId, deviceId, ts, blob } = obj;
  return signBlob({ type, from, to, callId, deviceId: deviceId || null, ts, blob: blob || null });
}

function verifyCallPacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  const { type, from, to, callId, deviceId, ts, blob } = obj;
  return verifyBlob({ type, from, to, callId, deviceId: deviceId || null, ts, blob: blob || null }, obj.sig, contactSignPublicKey);
}

function signDataPacket(obj) {
  const { type, from, to, sessionId, deviceId, ts, blob } = obj;
  return signBlob({ type, from, to, sessionId, deviceId: deviceId || null, ts, blob: blob || null });
}

function verifyDataPacket(obj, contactSignPublicKey) {
  if (!obj.sig || !contactSignPublicKey) return false;
  const { type, from, to, sessionId, deviceId, ts, blob } = obj;
  return verifyBlob({ type, from, to, sessionId, deviceId: deviceId || null, ts, blob: blob || null }, obj.sig, contactSignPublicKey);
}
// blob is optional and only call:invite uses it (see sendCallInvite). It is
// part of the signed body (signCallPacket covers it), so it cannot be swapped
// in transit.
function sendCallPacket(toId, type, callId, blob) {
  const obj = { type, from: state.publicId, to: toId, callId, ts: Date.now(), deviceId: state.deviceId, ...(blob ? { blob } : {}) };
  obj.sig = signCallPacket(obj);
  const viaRelay = sendToRelay(toId, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.info(`→ ${type.toUpperCase()}  to ${pid(toId)}  callId=${pid(callId)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
}

/* ── call notice — a real, encrypted app:message artifact left in the
   chat at the moment a call is attempted. Unlike call:invite (signed
   only, never buffered, live-only delivery), this rides the SAME channel
   as a normal text message — same X4DH-aware fanout, same auto-ack, same
   offline-buffer + push-notify path server-side. That's the whole point:
   a callee who's offline gets a push for this the same way they'd get
   one for any other message, and both sides keep a visible record of the
   attempt regardless of whether the call itself ever connects.

   type: "system" / kind: "call" rather than a plain text message — see
   the SYSTEM_ICON map + renderMessages' dedicated branch in
   meshchat-gui.js. kind exists so future system notices (a relay
   migration confirmation, a burn notice, etc.) can reuse this same
   rendering with their own icon/text rather than needing their own type.

   Text is a static placeholder for now — a later pass can make it
   state-aware (e.g. update the same id's text as the call phase
   advances) once that's actually wanted; no need to build that now.

   WHO the text names: the caller's network ID (state.publicId), never the
   login name (state.user). A contact's name is a purely local label — the
   receiver already has its own name for this ID, and meshchat-gui.js swaps
   the leading ID for it at render time (callNoticeText). The login name is
   not a secret, but there is no reason to put it on the wire. The format is
   rendered by an exact-match pattern in the GUI, so change both together.

   Covers voice and video calls ("…WebRTC connection" / "…WebRTC video
   connection"); never the data session kind — that one has no
   conversational surface to leave a notice for. ── */
async function sendCallNotice(id) {
  const contact = state.contacts[id];
  if (!contact || contact.blocked || !contact.encKey) return;

  const msgId = crypto.randomUUID();
  const ts    = Date.now();
  const kind  = contact.call?.media === "video" ? "WebRTC video connection" : "WebRTC connection";
  const text  = `${state.publicId} is attempting a ${kind}`;
  const sig   = signMessage({ id: msgId, from: state.publicId, type: "system", kind: "call", text, ts }, id);

  let status = "failed";
  let sentN  = null;
  let ackPointer = {};
  try {
    const me    = state.contacts[state.publicId];
    const relay = me?.lastRelay ? { wss: me.lastRelay } : undefined;
    sentN = nextSendCounter(id);
    ackPointer = getAckPointer(id) || {};
    const payload = { id: msgId, type: "system", kind: "call", text, ts, ...(sig ? { sig } : {}),
                       deviceId: state.deviceId, endpointId: state.endpointId, n: sentN, ...ackPointer, ...(relay ? { relay } : {}) };

    const res = await sendContent(id, payload, { hold: false, label: "CALL_NOTICE" });   // never held — a "calling…" notice hours late is wrong
    packetCache[msgId] = { envelope: res.fanned?.envelopes[0] || null, payload };
    status = res.outcome;
    if (res.fanned) mlog.info(`→ CALL_NOTICE  to   ${pid(id)}  ${fanSummary(res.fanned)}`);
  } catch(e) {
    mlog.err(`→ CALL_NOTICE  to   ${pid(id)} — send failed: ${e.message}`);
  }

  contact.messages = mergeMessages(contact.messages, [{ id: msgId, from: state.publicId, type: "system", kind: "call", text, ts, ...(sig ? { sig } : {}), valid: true, status, deviceId: state.deviceId, n: sentN, ...ackPointer }]);
  await saveContacts();
  if (state.currentChat === id) renderMessages();
  updateContactPreview();
}

/* ══════════════════════════════════════════
   CALL GUARDS — timers, busy, replay, "is this packet allowed right now"
   The call path used to trust packet order: an offer was accepted whenever
   the callId matched, which let a contact open our microphone (and now
   camera) while the call was still only RINGING, and nothing ever timed a
   call out. The data-session path (handleData*, armDataTimer) already
   does all of this; these mirror it.

   Rule of thumb used by every handler below: media is only touched, and an
   RTCPeerConnection only built, while contact.call.phase is "negotiating"
   for the callId in the packet — i.e. after the user answered (callee) or
   the callee claimed (caller).
══════════════════════════════════════════ */
// RING covers invite→answer (the callee is a human with a banner to look
// at); NEGOTIATE covers answer→connected (offer, answer, ICE over STUN).
const CALL_RING_TIMEOUT_MS      = 45_000;
const CALL_NEGOTIATE_TIMEOUT_MS = 25_000;
// Early-ICE queue cap (candidates that overtake the offer) — a handful of
// candidates, not a stream. Same figure as the data path.
const CALL_EARLY_ICE_MAX        = 50;
// An SDP with audio+video+ICE is a few KB; anything this big is not one.
const CALL_SDP_MAX_CHARS        = 100_000;
const CALL_ICE_MAX_CHARS        = 1_024;
// How many finished/seen callIds to remember for replay rejection. Memory
// only: it bounds replays within a session, which is the realistic case
// (a signed invite captured off the relay and re-sent).
const CALL_SEEN_MAX             = 200;

const callTimers     = {};            // contactId → timeout handle (at most one per call)
const callEarlyIce   = {};            // contactId → candidates that arrived before the pc existed
const seenCallIds    = new Set();     // callIds this device has already accepted an invite for

const callPeerName = (id) => state.contacts[id]?.name || pid(id);

// True while this device is party to a call with anyone (other than exceptId).
// The media layer is one shared localStream, and the GUI has one banner, so
// the state machine's "one call at a time" assumption is enforced here
// rather than hoped for.
function anyCallActive(exceptId = null) {
  return Object.keys(state.contacts).some(k =>
    k !== exceptId && (state.contacts[k].call?.phase || "idle") !== "idle");
}

// The call is exactly the one the packet/async step belongs to, and it is
// in the window where media may be open.
function callIsNegotiating(id, callId) {
  const c = state.contacts[id]?.call;
  return !!c && c.callId === callId && c.phase === "negotiating";
}

function rememberCallId(callId) {
  seenCallIds.add(callId);
  if (seenCallIds.size > CALL_SEEN_MAX) seenCallIds.delete(seenCallIds.values().next().value);
}

function clearCallTimer(id) {
  clearTimeout(callTimers[id]);
  delete callTimers[id];
}
function armCallTimer(id, ms) {
  clearCallTimer(id);
  callTimers[id] = setTimeout(() => { delete callTimers[id]; onCallTimeout(id); }, ms);
}

// What each phase's timeout means, and who tells the peer:
//   ringing      callee never answered — nothing to send (the caller's own
//                timer or its cancel covers its side); stop ringing silently
//   calling      no answer — tell the callee to stop ringing (call:cancel)
//   negotiating  never connected — tell the peer (call:end)
// "connected" has no timer: a call is allowed to last.
function onCallTimeout(id) {
  const c = state.contacts[id]?.call;
  if (!c || !c.callId) return;
  const phase = c.phase;
  if (phase === "ringing") {
    mlog.info(`CALL       ring timeout (callee side)  ${pid(id)}`);
    transition(id, { type: "call_cancelled" });
  } else if (phase === "calling") {
    mlog.info(`CALL       no answer from ${callPeerName(id)}`);
    showDataToast(`no answer from ${callPeerName(id)}`, false);
    sendCallPacket(id, "call:cancel", c.callId);
    transition(id, { type: "no_answer" });
  } else if (phase === "negotiating") {
    mlog.warn(`CALL       couldn't connect to ${callPeerName(id)} in time`);
    showDataToast(`couldn't connect to ${callPeerName(id)} in time — a firewall/NAT may be blocking the direct path (there is no relay for calls)`, false);
    sendCallPacket(id, "call:end", c.callId);
    transition(id, { type: "idle_timeout" });
  }
}

/* ── send side — called from onStateEnter / user actions ── */

// The invite carries the media kind. Voice invites stay exactly as they
// always were (no blob), so an older peer sees nothing new; a video invite
// carries { media: "video" } encrypted under the pairwise key like every
// other call blob, and is covered by the invite's signature.
async function sendCallInvite(id) {
  const contact = state.contacts[id];
  const callId  = contact?.call?.callId;
  if (!callId) return;
  let blob = null;
  if (contact.call.media === "video" && contact.encKey) {
    try { blob = await encryptMessage(contact.encKey, { media: "video" }); }
    catch(e) { mlog.warn(`→ CALL INVITE  to ${pid(id)} — blob encrypt failed (${e.message}), sending as voice`); }
  }
  // The call may have been cancelled while we were encrypting.
  const c = state.contacts[id]?.call;
  if (!c || c.callId !== callId || c.phase !== "calling") return;
  sendCallPacket(id, "call:invite", callId, blob);
}

// user-facing: initiate a call (withVideo: a video call)
function startCall(contactId, withVideo = false) {
  const contact = state.contacts[contactId];
  if (!contact || contact.blocked) return;
  if (contact.call && contact.call.phase !== "idle") return;
  if (anyCallActive(contactId)) {
    mlog.warn(`CALL       not starting — another call is in progress`);
    showDataToast("finish the current call first", false);
    return;
  }
  contact.call = { callId: crypto.randomUUID(), phase: "idle", role: null, media: withVideo ? "video" : "audio" };
  transition(contactId, { type: "call_started" });
}

// user-facing: answer an incoming call on THIS device. withVideo is only
// honoured if the caller actually offered video — an "answer with video"
// can't upgrade a voice call.
function answerCall(contactId, withVideo = false) {
  const contact = state.contacts[contactId];
  if (!contact?.call?.callId || contact.call.phase !== "ringing") return;
  const callId = contact.call.callId;
  contact.call.answerMedia = (withVideo && contact.call.media === "video") ? "video" : "audio";
  transition(contactId, { type: "claimed_here" });
  sendCallPacket(contactId, "call:claim", callId);          // tell the caller
  sendCallPacket(state.publicId, "call:claim", callId);     // tell our other devices to stop ringing
}

// user-facing: give up before answer / hang up
function cancelCall(contactId) {
  const contact = state.contacts[contactId];
  if (!contact?.call?.callId) return;
  sendCallPacket(contactId, "call:cancel", contact.call.callId);
  transition(contactId, { type: "call_cancelled" });
}

function endCall(contactId) {
  const contact = state.contacts[contactId];
  if (!contact?.call?.callId) return;
  sendCallPacket(contactId, "call:end", contact.call.callId);
  transition(contactId, { type: "call_ended" });
}

/* ── receive side ── */

async function handleCallInvite(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL INVITE  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  markOnline(msg.from);

  // Admission checks — run once now and once more after the (async) blob
  // decrypt below, since the state can change across the await.
  //  · A second invite while we're already past idle with this contact isn't
  //    a new call — could be a retry or a duplicate in-flight packet. Don't
  //    let it stomp a callId we (or another of our devices) may already be
  //    mid-negotiation on.
  //  · Busy: a call with someone else is in progress. Ignored silently — NOT
  //    answered with call:cancel, which would end the call at the caller for
  //    our other devices too. The caller's own ring timeout covers it, and the
  //    call notice message still lands in the chat as a missed-call record.
  //  · Replay: a callId we've already accepted once can't ring again, so a
  //    captured signed invite re-sent later is inert.
  const admissible = () => {
    if (contact.call && contact.call.phase !== "idle") {
      mlog.debug(`← CALL INVITE  from ${pid(msg.from)} — already in call (phase=${contact.call.phase}), ignored`);
      return false;
    }
    if (anyCallActive(msg.from)) {
      mlog.info(`← CALL INVITE  from ${pid(msg.from)} — busy with another call, ignored`);
      return false;
    }
    if (seenCallIds.has(msg.callId)) {
      mlog.debug(`← CALL INVITE  from ${pid(msg.from)} — callId already seen, ignored`);
      return false;
    }
    return true;
  };
  if (!admissible()) return;

  // Media kind. Only "video" in a valid blob makes it a video call; a missing,
  // undecryptable or odd blob is a plain voice call (what an older peer sends).
  let media = "audio";
  if (msg.blob) {
    try {
      const plain = await decryptMessage(msg.blob, contact.encKey);
      if (plain?.media === "video") media = "video";
    } catch(e) { mlog.debug(`← CALL INVITE  from ${pid(msg.from)} — blob unreadable, treated as voice`); }
  }
  if (!admissible()) return;

  rememberCallId(msg.callId);
  contact.call = { callId: msg.callId, phase: "idle", role: null, media };
  transition(msg.from, { type: "invite_received" });
}

async function handleCallClaim(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;

  if (msg.from === state.publicId) {
    // one of OUR OTHER devices answered — verify against our own signing
    // key, not a contact's, since this is self-addressed.
    const me = state.contacts[state.publicId];
    if (!verifyCallPacket(msg, me.signPublicKey)) {
      mlog.warn(`← CALL CLAIM   from self — signature invalid, dropped`);
      return;
    }
    if (msg.deviceId === state.deviceId) return; // our own echo, shouldn't happen
    const contactId = Object.keys(state.contacts)
      .find(id => state.contacts[id].call?.callId === msg.callId);
    if (!contactId) return; // stale — we're not tracking this callId (anymore)
    mlog.info(`← CALL CLAIM   from self — claimed on another device`);
    transition(contactId, { type: "claimed_elsewhere" });
    return;
  }

  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL CLAIM   from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.call?.callId !== msg.callId) {
    mlog.debug(`← CALL CLAIM   from ${pid(msg.from)} — callId mismatch/stale, ignored`);
    return;
  }
  markOnline(msg.from);
  transition(msg.from, { type: "claim_received" });
}

async function handleCallCancel(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL CANCEL  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.call?.callId !== msg.callId) return; // stale/unrelated call
  transition(msg.from, { type: "call_cancelled" });
}

async function handleCallEnd(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL END     from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.call?.callId !== msg.callId) return;
  transition(msg.from, { type: "call_ended" });
}

async function handleDataInvite(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA INVITE  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  markOnline(msg.from);
  if (contact.data && contact.data.phase !== "idle") {
    mlog.debug(`← DATA INVITE  from ${pid(msg.from)} — already in session (phase=${contact.data.phase}), ignored`);
    return;
  }
  contact.data = { sessionId: msg.sessionId, phase: "idle", role: null };
  transition(msg.from, { type: "invite_received" }, "data");
}

// Called by the cancel/end handlers before they transition. If the peer stops
// a session that was mid-negotiation or mid-test and this side hadn't seen its
// half succeed, that is a result worth telling the user about; a cancel while
// still ringing (the normal "caller gave up") and the end that follows a
// successful test (finished is set) are not.
function reportDataEndedEarly(id, verb) {
  const phase = state.contacts[id]?.data?.phase;
  if ((phase === "negotiating" || phase === "connected") && !dataConns[id]?.finished) {
    reportDataResult(id, false, `${dataPeerName(id)} ${verb} the data channel test before it finished`);
  }
}

async function handleDataClaim(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;

  if (msg.from === state.publicId) {
    // one of OUR OTHER devices accepted — verify against our own signing
    // key, not a contact's, since this is self-addressed. Same multi-device
    // dedup as call:claim: every device that was ringing on this sessionId
    // stops ringing, silently.
    const me = state.contacts[state.publicId];
    if (!verifyDataPacket(msg, me.signPublicKey)) {
      mlog.warn(`← DATA CLAIM   from self — signature invalid, dropped`);
      return;
    }
    if (msg.deviceId === state.deviceId) return;   // our own echo, shouldn't happen
    const contactId = Object.keys(state.contacts)
      .find(id => state.contacts[id].data?.sessionId === msg.sessionId);
    if (!contactId) return;   // stale — we're not tracking this sessionId (anymore)
    mlog.info(`← DATA CLAIM   from self — accepted on another device`);
    transition(contactId, { type: "claimed_elsewhere" }, "data");
    return;
  }

  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA CLAIM   from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId) {
    mlog.debug(`← DATA CLAIM   from ${pid(msg.from)} — sessionId mismatch/stale, ignored`);
    return;
  }
  markOnline(msg.from);
  transition(msg.from, { type: "claim_received" }, "data");
}

async function handleDataCancel(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA CANCEL  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId) return;
  reportDataEndedEarly(msg.from, "cancelled");
  transition(msg.from, { type: "session_cancelled" }, "data");
}

async function handleDataEnd(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA END     from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId) return;
  reportDataEndedEarly(msg.from, "ended");
  transition(msg.from, { type: "session_ended" }, "data");
}

// Callee side (mirrors handleCallOffer). Only valid while we've accepted
// (phase negotiating, role callee) — an offer outside that window is either
// stale or somebody poking, and answering it would open a peer connection
// the user never agreed to.
async function handleDataOffer(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA OFFER   from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId || contact.data.role !== "callee" || contact.data.phase !== "negotiating") {
    mlog.debug(`← DATA OFFER   from ${pid(msg.from)} — not expecting offer (phase=${contact.data?.phase}, role=${contact.data?.role}), ignored`);
    return;
  }
  markOnline(msg.from);
  let plain;
  try { plain = await decryptMessage(msg.blob, contact.encKey); }
  catch(e) { mlog.warn(`← DATA OFFER   from ${pid(msg.from)} — decrypt failed`); return; }
  if (typeof plain?.sdp !== "string") { mlog.warn(`← DATA OFFER   from ${pid(msg.from)} — no sdp, dropped`); return; }

  try {
    const pc = createDataPeerConnection(msg.from);
    // The offerer creates the channel; we only ever receive it. Anything
    // other than the one channel this feature defines is closed unseen.
    pc.ondatachannel = (ev) => {
      if (ev.channel.label !== "data") {
        mlog.debug(`DATA RTC   unexpected channel "${ev.channel.label}" — closed  ${pid(msg.from)}`);
        ev.channel.close();
        return;
      }
      const ent = dataConns[msg.from];
      if (!ent) return;
      ent.dataCh = ev.channel;
      wireDataChannel(msg.from, ev.channel);
    };
    await pc.setRemoteDescription({ type: "offer", sdp: plain.sdp });
    await flushDataIceQueue(msg.from);
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await sendDataSDP(msg.from, "data:answer", answer.sdp);
    mlog.info(`← DATA OFFER   from ${pid(msg.from)} — answered`);
  } catch(e) {
    mlog.err(`DATA RTC   answer failed: ${e.message}`);
    transition(msg.from, { type: "rtc_failed" }, "data");
  }
}
 
async function handleDataAnswer(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA ANSWER  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId || contact.data.role !== "caller") {
    mlog.debug(`← DATA ANSWER  from ${pid(msg.from)} — not expecting answer, ignored`);
    return;
  }
  markOnline(msg.from);
  const entry = dataConns[msg.from];
  if (!entry) { mlog.warn(`← DATA ANSWER  from ${pid(msg.from)} — no pc, dropped`); return; }
  try {
    const plain = await decryptMessage(msg.blob, contact.encKey);
    await entry.pc.setRemoteDescription({ type: "answer", sdp: plain.sdp });
    await flushDataIceQueue(msg.from);
    mlog.info(`← DATA ANSWER  from ${pid(msg.from)} — remote set`);
  } catch(e) {
    mlog.err(`← DATA ANSWER  from ${pid(msg.from)} — failed: ${e.message}`);
    transition(msg.from, { type: "rtc_failed" }, "data");
  }
}
 
async function handleDataIce(msg) {
  if (!msg.from || !msg.to || !msg.sessionId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyDataPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← DATA ICE     from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.data?.sessionId !== msg.sessionId || contact.data.phase === "idle") return; // stale/unrelated session
 
  let plain;
  try { plain = await decryptMessage(msg.blob, contact.encKey); }
  catch(e) { mlog.warn(`← DATA ICE     from ${pid(msg.from)} — decrypt failed`); return; }
 
  const entry = dataConns[msg.from];
  if (!entry) {
    // Callee side: the offerer's candidates can overtake its offer (its
    // trickle ICE starts the moment setLocalDescription runs, while the
    // offer still has to be encrypted and signed), and this handler can also
    // finish its decrypt before handleDataOffer has built the connection.
    // Hold them instead of dropping them; createDataPeerConnection adopts
    // the queue. Capped — this is a few candidates, not a stream.
    const q = (dataEarlyIce[msg.from] ||= []);
    if (q.length < DATA_EARLY_ICE_MAX) q.push(plain);
    return;
  }
  if (entry.pc.remoteDescription) {
    try { await entry.pc.addIceCandidate(plain); }
    catch(e) { mlog.debug(`DATA RTC   addIceCandidate failed: ${e.message}`); }
  } else {
    entry.iceQueue.push(plain);
  }
}
//  send + receive for offer/answer/ice

async function sendCallSDP(id, type, sdp) {
  const contact = state.contacts[id];
  if (!contact?.call?.callId || !contact.encKey) return;
  const blob = await encryptMessage(contact.encKey, { sdp });
  const obj  = { type, from: state.publicId, to: id, callId: contact.call.callId, ts: Date.now(), deviceId: state.deviceId, blob };
  obj.sig = signCallPacket(obj);
  const viaRelay = sendToRelay(id, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.info(`→ ${type.toUpperCase()}  to ${pid(id)}  callId=${pid(contact.call.callId)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
}

async function sendCallIce(id, candidate) {
  const contact = state.contacts[id];
  if (!contact?.call?.callId || !contact.encKey) return;
  const blob = await encryptMessage(contact.encKey, candidate.toJSON());
  const obj  = { type: "call:ice", from: state.publicId, to: id, callId: contact.call.callId, ts: Date.now(), deviceId: state.deviceId, blob };
  obj.sig = signCallPacket(obj);
  const viaRelay = sendToRelay(id, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.debug(`→ CALL ICE     to ${pid(id)}  callId=${pid(contact.call.callId)}`);
}

async function handleCallOffer(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL OFFER   from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  // Strict, like handleDataOffer: only while we have ANSWERED (negotiating).
  // Without the phase check a contact could send an offer while the call was
  // merely ringing and have us open the microphone — and now the camera —
  // before the user had agreed to anything.
  if (contact.call?.callId !== msg.callId || contact.call.role !== "callee" || contact.call.phase !== "negotiating") {
    mlog.debug(`← CALL OFFER   from ${pid(msg.from)} — not expecting offer (phase=${contact.call?.phase}, role=${contact.call?.role}), ignored`);
    return;
  }
  if (rtcConns[msg.from]) { mlog.debug(`← CALL OFFER   from ${pid(msg.from)} — already have a connection, duplicate ignored`); return; }
  markOnline(msg.from);
  let plain;
  try { plain = await decryptMessage(msg.blob, contact.encKey); }
  catch(e) { mlog.warn(`← CALL OFFER   from ${pid(msg.from)} — decrypt failed`); return; }
  if (typeof plain?.sdp !== "string" || plain.sdp.length > CALL_SDP_MAX_CHARS) {
    mlog.warn(`← CALL OFFER   from ${pid(msg.from)} — no/oversized sdp, dropped`);
    return;
  }
  // State may have moved on while we were decrypting (cancel, timeout).
  if (!callIsNegotiating(msg.from, msg.callId) || rtcConns[msg.from]) return;

  // What WE send is the user's choice (the button they pressed), and is only
  // ever video if the invite said video. Whatever the offer SDP contains
  // beyond that is answered "inactive" below, never trusted.
  const wantVideo = contact.call.answerMedia === "video" && contact.call.media === "video";
  try {
    const pc = await createPeerConnection(msg.from);
    await pc.setRemoteDescription({ type: "offer", sdp: plain.sdp });
    const stream = await acquireMedia(msg.from, msg.callId, wantVideo);
    if (!stream) return;   // call ended while the permission prompt was up — media already released

    stream.getAudioTracks().forEach(t => pc.addTrack(t, stream));
    const camTrack = wantVideo ? stream.getVideoTracks()[0] : null;
    if (camTrack) rtcConns[msg.from].camSender = pc.addTrack(camTrack, stream);
    // Any m-section we are not sending on: a video one is recvonly if the
    // user chose video (we can still watch even without a camera), everything
    // else is inactive — an audio-only answer receives no video either.
    for (const t of pc.getTransceivers()) {
      if (t.sender.track) continue;
      t.direction = (t.receiver.track.kind === "video" && wantVideo) ? "recvonly" : "inactive";
    }
    callMedia.camOn = !!camTrack;
    await flushIceQueue(msg.from);

    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await sendCallSDP(msg.from, "call:answer", answer.sdp);
    mlog.info(`← CALL OFFER   from ${pid(msg.from)} — answered${wantVideo ? (camTrack ? " (video)" : " (video, no camera — receive only)") : ""}`);
    callOverlayChanged(msg.from);
  } catch(e) {
    mlog.err(`RTC        answer failed: ${e.message}`);
    transition(msg.from, { type: "rtc_failed" });
  }
}

async function handleCallAnswer(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL ANSWER  from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  if (contact.call?.callId !== msg.callId || contact.call.role !== "caller" || contact.call.phase !== "negotiating") {
    mlog.debug(`← CALL ANSWER  from ${pid(msg.from)} — not expecting answer (phase=${contact.call?.phase}), ignored`);
    return;
  }
  markOnline(msg.from);
  const entry = rtcConns[msg.from];
  if (!entry) { mlog.warn(`← CALL ANSWER  from ${pid(msg.from)} — no pc, dropped`); return; }
  // A duplicate/replayed answer would make setRemoteDescription throw and
  // take down a call that is working — only the first one, while we are
  // actually waiting for it, is applied.
  if (entry.pc.signalingState !== "have-local-offer") {
    mlog.debug(`← CALL ANSWER  from ${pid(msg.from)} — not waiting for an answer (signaling=${entry.pc.signalingState}), ignored`);
    return;
  }
  try {
    const plain = await decryptMessage(msg.blob, contact.encKey);
    if (typeof plain?.sdp !== "string" || plain.sdp.length > CALL_SDP_MAX_CHARS) {
      mlog.warn(`← CALL ANSWER  from ${pid(msg.from)} — no/oversized sdp, dropped`);
      return;
    }
    if (entry.pc.signalingState !== "have-local-offer" || rtcConns[msg.from] !== entry) return;   // changed during decrypt
    await entry.pc.setRemoteDescription({ type: "answer", sdp: plain.sdp });
    await flushIceQueue(msg.from);
    mlog.info(`← CALL ANSWER  from ${pid(msg.from)} — remote set`);
    await reconcileVideoAfterAnswer(msg.from, entry);
  } catch(e) {
    mlog.err(`← CALL ANSWER  from ${pid(msg.from)} — failed: ${e.message}`);
    transition(msg.from, { type: "rtc_failed" });
  }
}

async function handleCallIce(msg) {
  if (!msg.from || !msg.to || !msg.callId || !isAddressedToMe(msg.to)) return;
  const contact = state.contacts[msg.from];
  if (!contact || contact.blocked) return;
  if (!verifyCallPacket(msg, contact.signPublicKey)) {
    mlog.warn(`← CALL ICE     from ${pid(msg.from)} — signature invalid, dropped`);
    return;
  }
  // Candidates only mean something once the call has been answered — the
  // offer (and with it any peer connection) doesn't exist before that.
  const iceAllowed = () => {
    const c = contact.call;
    return c?.callId === msg.callId && (c.phase === "negotiating" || c.phase === "connected");
  };
  if (!iceAllowed()) return; // stale/unrelated call, or not answered yet

  let plain;
  try { plain = await decryptMessage(msg.blob, contact.encKey); }
  catch(e) { mlog.warn(`← CALL ICE     from ${pid(msg.from)} — decrypt failed`); return; }
  if (typeof plain?.candidate !== "string" || plain.candidate.length > CALL_ICE_MAX_CHARS) return;
  if (!iceAllowed()) return;   // call ended during the decrypt — don't leave a queue behind

  const entry = rtcConns[msg.from];
  if (!entry) {
    // Callee side: the caller's candidates can overtake its offer (trickle
    // ICE starts the moment setLocalDescription runs, while the offer still
    // has to be encrypted and signed). Hold them instead of dropping them;
    // createPeerConnection adopts the queue. Capped, and rtcClose clears it.
    const q = (callEarlyIce[msg.from] ||= []);
    if (q.length < CALL_EARLY_ICE_MAX) q.push(plain);
    return;
  }
  if (entry.pc.remoteDescription) {
    try { await entry.pc.addIceCandidate(plain); }
    catch(e) { mlog.debug(`RTC        addIceCandidate failed: ${e.message}`); }
  } else if (entry.iceQueue.length < CALL_EARLY_ICE_MAX) {
    entry.iceQueue.push(plain);
  }
}

/* ══════════════════════════════════════════
   RTC — voice, plus video when both sides want it. One
   RTCPeerConnection per contact, keyed by contactId.
   iceQueue holds candidates that arrive before the remote
   description is set (trickle ICE races the SDP exchange).

   Video rides the SAME peer connection and the same signalling as voice:
   the caller's offer simply has a video m-section when the invite said
   video, and the callee's answer fills it in (or sets it inactive for an
   "audio only" answer). There is no renegotiation after that — camera
   on/off is a track swap on an existing sender (replaceTrack), so it needs
   no signalling at all. Consequence: a call that starts audio-only can't be
   upgraded to video mid-call; start a new one.
══════════════════════════════════════════ */
const RTC_CONFIG = {
  iceServers: [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    { urls: "stun:global.stun.twilio.com:3478" }
  ]
};
// Tunables for the local media. Ideal, not exact: the browser picks the
// nearest the camera can do, and WebRTC adapts the bitrate to the path
// (there is no TURN, so a direct path with unknown headroom is the norm).
const AUDIO_CONSTRAINTS = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
const VIDEO_CONSTRAINTS = { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 }, facingMode: "user" };

const rtcConns   = {};   // contactId → { pc, iceQueue: [], camSender, remoteAudio, remoteVideo }

// Single shared local stream — safe because anyCallActive() now enforces
// one call at a time (startCall refuses, handleCallInvite ignores a second
// invite). If that ever changes (concurrent calls to different contacts),
// this needs to become per-call.
let localStream = null;

// Per-call media state the overlay reads (see getCallView). Reset by rtcClose.
const callMedia = { camOn: false, micOn: true, camBusy: false, localPreview: null };
function resetCallMedia() {
  callMedia.camOn = false; callMedia.micOn = true; callMedia.camBusy = false; callMedia.localPreview = null;
}

// Is THIS side sending/receiving video on this call? Derived from what the
// user chose (caller: the button pressed; callee: the answer button) and, on
// the caller, whether the callee's answer actually kept video (videoDeclined).
function isVideoCall(id) {
  const c = state.contacts[id]?.call;
  if (!c) return false;
  if (c.role === "caller") return c.media === "video" && !c.videoDeclined;
  return c.media === "video" && c.answerMedia === "video";
}

function callOverlayChanged(id) { updateCallOverlay(id); }

// Camera and microphone. With wantVideo the first attempt asks for both in
// one request (one permission prompt); if that fails each is retried on its
// own so a missing camera doesn't cost us the microphone or vice versa.
// A missing/denied microphone still falls back to the synthetic track, as
// before, so signalling can be tested on a machine with no hardware; a
// missing camera just means no video from this side.
async function getLocalStream(wantVideo = false) {
  if (localStream) return localStream;
  let stream = null;
  if (wantVideo) {
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: AUDIO_CONSTRAINTS, video: VIDEO_CONSTRAINTS });
      mlog.info("RTC        mic + camera acquired");
    } catch(e) {
      mlog.warn(`RTC        mic+camera request failed (${e.message}) — trying them separately`);
    }
  }
  if (!stream) {
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: AUDIO_CONSTRAINTS });
      mlog.info("RTC        mic acquired");
    } catch(e) {
      mlog.warn(`RTC        mic unavailable (${e.message}) — using synthetic test track`);
      stream = createSyntheticAudioStream();
    }
    if (wantVideo) {
      try {
        const v = await navigator.mediaDevices.getUserMedia({ video: VIDEO_CONSTRAINTS });
        v.getVideoTracks().forEach(t => stream.addTrack(t));
        mlog.info("RTC        camera acquired");
      } catch(e) {
        mlog.warn(`RTC        camera unavailable (${e.message}) — no video from this side`);
        showDataToast(`camera unavailable — ${e.message}`, false);
      }
    }
  }
  localStream = stream;
  return localStream;
}

// Silent (near-silent, actually — 0 gain sine) audio track for testing the
// RTC signaling path without real hardware. NOT for production use — this
// exists purely so offer/answer/ICE can be validated end-to-end on a
// machine with no mic. Remove or gate behind a debug flag once real
// hardware testing starts.
function createSyntheticAudioStream() {
  const ctx  = new AudioContext();
  const osc  = ctx.createOscillator();
  const gain = ctx.createGain();
  gain.gain.value = 0;   // silent — just needs to be a live track, not actually audible
  osc.connect(gain);
  const dest = ctx.createMediaStreamDestination();
  gain.connect(dest);
  osc.start();
  return dest.stream;
}

function releaseLocalStream() {
  if (localStream) {
    localStream.getTracks().forEach(t => t.stop());
    localStream = null;
    mlog.debug("RTC        mic/camera released");
  }
  callMedia.localPreview = null;
}

// THE choke point for opening the microphone/camera for a call. Both the
// caller (rtcOffer) and the callee (handleCallOffer) go through here, and
// it re-checks the phase on both sides of the permission prompt: the prompt
// can stay open for as long as the user likes, and if the call was
// cancelled/timed out meanwhile, rtcClose has already run (and found nothing
// to release) — so whatever the prompt yields afterwards has to be released
// here, or the mic/camera would stay live with no call.
async function acquireMedia(id, callId, wantVideo) {
  if (!callIsNegotiating(id, callId)) return null;
  const stream = await getLocalStream(wantVideo);
  if (!callIsNegotiating(id, callId)) {
    if (!anyCallActive()) releaseLocalStream();
    return null;
  }
  callMedia.micOn = true;
  refreshLocalPreview();
  return stream;
}

function refreshLocalPreview() {
  const t = localStream?.getVideoTracks()[0];
  callMedia.localPreview = t ? new MediaStream([t]) : null;
}

async function createPeerConnection(id) {
  if (rtcConns[id]?.pc) return rtcConns[id].pc;
  const pc = new RTCPeerConnection(RTC_CONFIG);
  // Adopt candidates that overtook the offer (see handleCallIce).
  const entry = { pc, iceQueue: callEarlyIce[id] || [], camSender: null, remoteAudio: null, remoteVideo: null };
  delete callEarlyIce[id];
  rtcConns[id] = entry;

  pc.onicecandidate = (e) => { if (e.candidate) sendCallIce(id, e.candidate); };

  // Remote tracks are collected into our own MediaStreams by kind rather than
  // relying on e.streams[0]: the stream id travels in the SDP (msid), and
  // this way a peer that doesn't set one still works. Audio plays through a
  // hidden <audio>; video goes to the overlay's <video> via getCallView, and
  // only on a call where video was agreed — a video m-section in an offer
  // for a voice call is never rendered.
  pc.ontrack = (e) => {
    if (rtcConns[id] !== entry) return;
    if (e.track.kind === "audio") {
      entry.remoteAudio ||= new MediaStream();
      entry.remoteAudio.addTrack(e.track);
      let audioEl = document.getElementById("remoteAudio_" + id);
      if (!audioEl) {
        audioEl = document.createElement("audio");
        audioEl.id = "remoteAudio_" + id;
        audioEl.autoplay = true;
        document.body.appendChild(audioEl);
      }
      audioEl.srcObject = entry.remoteAudio;
      mlog.info(`RTC        remote audio attached  ${pid(id)}`);
    } else if (e.track.kind === "video") {
      if (!isVideoCall(id)) { mlog.debug(`RTC        remote video ignored (not a video call)  ${pid(id)}`); return; }
      entry.remoteVideo ||= new MediaStream();
      entry.remoteVideo.addTrack(e.track);
      // The remote camera going off/on shows up as the track muting/unmuting.
      e.track.onmute   = () => callOverlayChanged(id);
      e.track.onunmute = () => callOverlayChanged(id);
      mlog.info(`RTC        remote video attached  ${pid(id)}`);
      callOverlayChanged(id);
    }
  };

  pc.onconnectionstatechange = () => {
    mlog.debug(`RTC        state=${pc.connectionState}  ${pid(id)}`);
    if (pc.connectionState === "connected") transition(id, { type: "rtc_connected" });
    else if (pc.connectionState === "failed") transition(id, { type: "rtc_failed" });
    else if (pc.connectionState === "closed") transition(id, { type: "rtc_closed" });
  };

  return pc;
}

async function flushIceQueue(id) {
  const entry = rtcConns[id];
  if (!entry) return;
  for (const cand of entry.iceQueue) {
    try { await entry.pc.addIceCandidate(cand); }
    catch(e) { mlog.debug(`RTC        queued ICE add failed: ${e.message}`); }
  }
  entry.iceQueue = [];
}

// Caller side. Media is opened only through acquireMedia (phase-checked).
// With a video call and no usable camera we still offer video as recvonly —
// we can watch them even though they can't see us.
async function rtcOffer(id) {
  const call      = state.contacts[id]?.call;
  const callId    = call?.callId;
  const wantVideo = call?.media === "video";
  try {
    const pc     = await createPeerConnection(id);
    const entry  = rtcConns[id];
    const stream = await acquireMedia(id, callId, wantVideo);
    if (!stream) return;   // call ended while the permission prompt was up — media already released
    if (rtcConns[id] !== entry) return;

    stream.getAudioTracks().forEach(t => pc.addTrack(t, stream));
    const cam = wantVideo ? stream.getVideoTracks()[0] : null;
    if (wantVideo) {
      if (cam) entry.camSender = pc.addTrack(cam, stream);
      else     pc.addTransceiver("video", { direction: "recvonly" });
    }
    callMedia.camOn = !!cam;
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await sendCallSDP(id, "call:offer", offer.sdp);
    mlog.info(`RTC        offer sent  ${pid(id)}${wantVideo ? (cam ? " (video)" : " (video, no camera — receive only)") : ""}`);
    callOverlayChanged(id);
  } catch(e) {
    mlog.err(`RTC        offer failed: ${e.message}`);
    transition(id, { type: "rtc_failed" });
  }
}

// After the callee's answer is applied: did video survive? The answer's
// direction for the video m-section tells us. "inactive" = they answered
// audio-only, so the call is voice-only from here and our camera has no
// reason to stay on; anything without "send" means they won't receive our
// video, same conclusion for the camera. currentDirection being null (not
// reported) leaves everything as it is.
async function reconcileVideoAfterAnswer(id, entry) {
  const c = state.contacts[id]?.call;
  if (!c || c.role !== "caller" || c.media !== "video") return;
  const vt  = entry.pc.getTransceivers().find(t => t.receiver.track.kind === "video");
  const dir = vt?.currentDirection;
  if (!vt || dir === "inactive") {
    c.videoDeclined = true;
    mlog.info(`CALL       ${callPeerName(id)} answered audio only`);
    showDataToast(`${callPeerName(id)} answered audio only`, true);
  }
  if (!vt || (dir && !dir.includes("send"))) await dropCamera(entry);
  callOverlayChanged(id);
}

// Really stops the camera (track.stop() — the hardware light goes out), then
// detaches it from the sender. replaceTrack(null) needs no renegotiation.
function stopLocalCameraTracks() {
  if (!localStream) return;
  localStream.getVideoTracks().forEach(t => { t.stop(); localStream.removeTrack(t); });
  refreshLocalPreview();
}
async function dropCamera(entry) {
  stopLocalCameraTracks();
  callMedia.camOn = false;
  const sender = entry.camSender;
  entry.camSender = null;          // nothing left to toggle
  try { await sender?.replaceTrack(null); } catch(e) { mlog.debug(`RTC        replaceTrack(null) failed: ${e.message}`); }
}

// User-facing (overlay button): camera off = stop the track for real; camera
// on = a fresh getUserMedia (which may re-prompt on some browsers) swapped
// into the same sender. Only possible when a video send direction was
// negotiated (entry.camSender) — see the header comment on upgrades.
async function setCameraEnabled(id, on) {
  const entry = rtcConns[id];
  if (!entry?.camSender || callMedia.camBusy) return;
  callMedia.camBusy = true;
  try {
    if (!on) {
      stopLocalCameraTracks();
      callMedia.camOn = false;
      await entry.camSender.replaceTrack(null);
      mlog.info(`RTC        camera off  ${pid(id)}`);
    } else {
      const s     = await navigator.mediaDevices.getUserMedia({ video: VIDEO_CONSTRAINTS });
      const track = s.getVideoTracks()[0];
      if (rtcConns[id] !== entry || !localStream) { track.stop(); return; }   // call ended meanwhile
      localStream.addTrack(track);
      refreshLocalPreview();
      await entry.camSender.replaceTrack(track);
      callMedia.camOn = true;
      mlog.info(`RTC        camera on  ${pid(id)}`);
    }
  } catch(e) {
    mlog.warn(`RTC        camera ${on ? "on" : "off"} failed: ${e.message}`);
    showDataToast(`camera: ${e.message}`, false);
  } finally {
    callMedia.camBusy = false;
    callOverlayChanged(id);
  }
}

// Mic mute is enabled=false (silence, track stays) — only the camera needs
// the hardware actually released.
function setMicEnabled(id, on) {
  if (!rtcConns[id] || !localStream) return;
  localStream.getAudioTracks().forEach(t => { t.enabled = on; });
  callMedia.micOn = on;
  callOverlayChanged(id);
}

// Everything the overlay needs, in one read.
function getCallView(id) {
  const entry = rtcConns[id];
  const vt    = entry?.remoteVideo?.getVideoTracks()[0];
  return {
    video:        isVideoCall(id),
    camOn:        callMedia.camOn,
    camCanToggle: !!entry?.camSender,
    micOn:        callMedia.micOn,
    localVideo:   callMedia.camOn ? callMedia.localPreview : null,
    remoteVideo:  entry?.remoteVideo || null,
    remoteLive:   !!vt && !vt.muted && vt.readyState === "live",
  };
}

// real implementation — replaces the old stub
function rtcClose(id) {
  const entry = rtcConns[id];
  if (entry) { entry.pc.close(); delete rtcConns[id]; }
  delete callEarlyIce[id];
  const audioEl = document.getElementById("remoteAudio_" + id);
  if (audioEl) { audioEl.srcObject = null; audioEl.remove(); }
  if (!anyCallActive(id)) { releaseLocalStream(); resetCallMedia(); }
  mlog.debug(`RTC        closed  ${pid(id)}`);
}

/* ══════════════════════════════════════════
   DATA SESSIONS — user-facing entry points
   A data session is a connection test, nothing more: the caller opens a
   WebRTC data channel to one contact, sends a single ping, the callee
   echoes it, the caller reports "works · N ms" and ends the session. It
   exists to answer "can these two devices reach each other directly?"
   (there is no TURN — see protocol.md — so sometimes they can't), and to
   keep the full invite/accept/offer/answer/ICE/channel machinery alive and
   exercised for whatever builds on it later. Nothing from the channel is
   stored or forwarded anywhere.

   Mirrors startCall/cancelCall/endCall/answerCall exactly, data-flavored.
   The header button (meshchat-gui.js) drives start/cancel/end; the accept
   banner drives answer/cancel. sessionId plays the same role callId does
   for calls: assigned once here, never touched again by transition()
   itself.
══════════════════════════════════════════ */
function startData(id) {
  const contact = state.contacts[id];
  if (!contact || contact.blocked) return;
  if (contact.data && contact.data.phase !== "idle") return;
  contact.data = { sessionId: crypto.randomUUID(), phase: "idle", role: null };
  transition(id, { type: "session_started" }, "data");
}

function cancelData(id) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId) return;
  sendDataPacket(id, "data:cancel", contact.data.sessionId);
  transition(id, { type: "session_cancelled" }, "data");
}

function endData(id) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId) return;
  sendDataPacket(id, "data:end", contact.data.sessionId);
  transition(id, { type: "session_ended" }, "data");
}

// user-facing: accept an incoming test on THIS device. Claims twice, same as
// answerCall: once to the caller (advances their state), once to our own
// identity so our other devices stop ringing (handleDataClaim's self branch).
function answerData(id) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId || contact.data.phase !== "ringing") return;
  const sessionId = contact.data.sessionId;
  transition(id, { type: "claimed_here" }, "data");
  sendDataPacket(id, "data:claim", sessionId);
  sendDataPacket(state.publicId, "data:claim", sessionId);
}

/* ══════════════════════════════════════════
   DATA signalling + RTC — statemachine.js's onDataStateEnter calls these.
     sendDataInvite / sendDataPacket — signing (signDataPacket) + send
     dataRtcOffer / dataRtcClose — RTCPeerConnection + one data channel
       (labelled "data"); mirrors rtcOffer/rtcClose but createDataChannel
       instead of getUserMedia/addTrack. The answering half is
       handleDataOffer (callee side).
     sendDataPing / onDataReceived — the ping/echo itself
     armDataTimer / onDataTimeout / reportDataResult — what happens when it
       doesn't work, and how either outcome is surfaced
══════════════════════════════════════════ */
function sendDataPacket(id, type, sessionId) {
  const obj = { type, from: state.publicId, to: id, sessionId, ts: Date.now(), deviceId: state.deviceId };
  obj.sig = signDataPacket(obj);
  const viaRelay = sendToRelay(id, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.info(`→ ${type.toUpperCase()}  to ${pid(id)}  session=${pid(sessionId)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
}

function sendDataInvite(id) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId) return;
  sendDataPacket(id, "data:invite", contact.data.sessionId);
}

// Timeouts. RING covers invite→accept (the callee is a human with a banner
// to look at); NEGOTIATE covers accept→result, i.e. ICE plus the ping — long
// enough for a slow STUN round trip, short enough that "it doesn't work" is
// an answer rather than a wait.
const DATA_RING_TIMEOUT_MS      = 30_000;
const DATA_NEGOTIATE_TIMEOUT_MS = 20_000;
// The only traffic this channel is meant to carry is two tiny JSON strings,
// so anything bigger is not from this feature. Checked before JSON.parse.
const DATA_MAX_MSG_CHARS        = 128;
// A well-behaved caller sends exactly one ping; this is the slack, not the
// expectation. Bounds how much a misbehaving peer can make us echo.
const DATA_MAX_PONGS            = 3;
const DATA_EARLY_ICE_MAX        = 50;

// contactId → { pc, dataCh, iceQueue, pingNonce, pingSentAt, pongsSent, finished }
// finished: this side has seen its half of the test succeed. After that, the
// peer tearing the connection down is expected and must not be reported as a
// failure (see createDataPeerConnection's onconnectionstatechange).
const dataConns    = {};
const dataEarlyIce = {};   // contactId → candidates that arrived before the pc existed
const dataTimers   = {};   // contactId → timeout handle (at most one per session)

const dataPeerName = (id) => state.contacts[id]?.name || pid(id);
 
async function sendDataSDP(id, type, sdp) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId || !contact.encKey) return;
  const blob = await encryptMessage(contact.encKey, { sdp });
  const obj  = { type, from: state.publicId, to: id, sessionId: contact.data.sessionId,
                 ts: Date.now(), deviceId: state.deviceId, blob };
  obj.sig = signDataPacket(obj);
  const viaRelay = sendToRelay(id, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.info(`→ ${type.toUpperCase()}  to ${pid(id)}  session=${pid(contact.data.sessionId)}  via=${viaRelay ? "relay" : "signal(fallback)"}`);
}
 
async function sendDataIce(id, candidate) {
  const contact = state.contacts[id];
  if (!contact?.data?.sessionId || !contact.encKey) return;
  const blob = await encryptMessage(contact.encKey, candidate.toJSON());
  const obj  = { type: "data:ice", from: state.publicId, to: id, sessionId: contact.data.sessionId,
                 ts: Date.now(), deviceId: state.deviceId, blob };
  obj.sig = signDataPacket(obj);
  const viaRelay = sendToRelay(id, obj, false);
  if (!viaRelay) sendSignal(obj);
  mlog.debug(`→ DATA ICE     to ${pid(id)}  session=${pid(contact.data.sessionId)}`);
}
 
function createDataPeerConnection(id) {
  if (dataConns[id]?.pc) return dataConns[id].pc;
  const pc = new RTCPeerConnection(RTC_CONFIG);   // reuse the same STUN-only config as calls
  const entry = { pc, dataCh: null, iceQueue: dataEarlyIce[id] || [],
                  pingNonce: null, pingSentAt: 0, pongsSent: 0, finished: false };
  delete dataEarlyIce[id];
  dataConns[id] = entry;
 
  pc.onicecandidate = (e) => { if (e.candidate) sendDataIce(id, e.candidate); };
 
  pc.onconnectionstatechange = () => {
    mlog.debug(`DATA RTC   state=${pc.connectionState}  ${pid(id)}`);
    if (pc.connectionState === "connected") transition(id, { type: "rtc_connected" }, "data");
    else if (pc.connectionState === "failed") {
      // After a successful test the caller closes its end straight away; on
      // our side that can surface as "failed" before the data:end signal
      // arrives. Not a failure — the test already worked.
      if (entry.finished) { mlog.debug(`DATA RTC   post-test teardown, ignored  ${pid(id)}`); return; }
      transition(id, { type: "rtc_failed" }, "data");
    }
    else if (pc.connectionState === "closed") transition(id, { type: "rtc_closed" }, "data");
  };
 
  return pc;
}
 
async function flushDataIceQueue(id) {
  const entry = dataConns[id];
  if (!entry) return;
  for (const cand of entry.iceQueue) {
    try { await entry.pc.addIceCandidate(cand); }
    catch(e) { mlog.debug(`DATA RTC   queued ICE add failed: ${e.message}`); }
  }
  entry.iceQueue = [];
}
 
// Offerer side only (mirrors rtcOffer for calls), but unlike calls there is
// no media to acquire — this creates the data channel up front instead.
async function dataRtcOffer(id) {
  try {
    const pc    = createDataPeerConnection(id);
    const entry = dataConns[id];
 
    entry.dataCh = pc.createDataChannel("data");
    wireDataChannel(id, entry.dataCh);
 
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await sendDataSDP(id, "data:offer", offer.sdp);
    mlog.info(`DATA RTC   offer sent  ${pid(id)}`);
  } catch(e) {
    mlog.err(`DATA RTC   offer failed: ${e.message}`);
    transition(id, { type: "rtc_failed" }, "data");
  }
}
 
function dataRtcClose(id) {
  const entry = dataConns[id];
  if (entry) {
    entry.dataCh?.close();
    entry.pc.close();
    delete dataConns[id];
  }
  delete dataEarlyIce[id];
  mlog.debug(`DATA RTC   closed  ${pid(id)}`);
}
 
// Wiring for the data channel — shared by both sides (the offerer wires the
// channel it created, the answerer wires the one handed to ondatachannel).
// The caller pings the moment its end opens; the callee just listens.
function wireDataChannel(id, ch) {
  ch.binaryType = "arraybuffer";
  ch.onopen = () => {
    mlog.info(`DATA RTC   data channel open  ${pid(id)}`);
    if (state.contacts[id]?.data?.role === "caller") sendDataPing(id);
  };
  ch.onclose = () => mlog.debug(`DATA RTC   data channel closed  ${pid(id)}`);
  ch.onmessage = (e) => onDataReceived(id, e.data);
}

function sendDataPing(id) {
  const entry = dataConns[id];
  if (!entry?.dataCh || entry.dataCh.readyState !== "open") return;
  entry.pingNonce  = Math.random().toString(36).slice(2, 10);
  entry.pingSentAt = performance.now();
  entry.dataCh.send(JSON.stringify({ t: "ping", n: entry.pingNonce }));
  mlog.debug(`DATA RTC   ping sent  ${pid(id)}`);
}

// The receive hook. Strict on purpose — this is a channel to a peer that has
// only been trusted enough to talk to, not one whose content we act on:
// strings only, short, one known shape, a nonce that must match what we sent,
// and role-gated (only a callee answers a ping, only a caller accepts a pong).
function onDataReceived(id, data) {
  const entry = dataConns[id];
  if (!entry) return;
  if (typeof data !== "string" || data.length > DATA_MAX_MSG_CHARS) {
    mlog.debug(`DATA RTC   dropped non-conforming message  ${pid(id)}`);
    return;
  }
  let msg;
  try { msg = JSON.parse(data); } catch(e) { return; }
  if (!msg || typeof msg.n !== "string" || msg.n.length > 32) return;

  const role = state.contacts[id]?.data?.role;
  if (msg.t === "ping" && role === "callee") {
    if (entry.pongsSent >= DATA_MAX_PONGS || entry.dataCh?.readyState !== "open") return;
    entry.pongsSent++;
    entry.dataCh.send(JSON.stringify({ t: "pong", n: msg.n }));
    if (!entry.finished) {
      entry.finished = true;
      reportDataResult(id, true, `data channel with ${dataPeerName(id)} works (they ran the test)`);
    }
  } else if (msg.t === "pong" && role === "caller" && entry.pingNonce !== null && msg.n === entry.pingNonce) {
    const rtt = Math.max(1, Math.round(performance.now() - entry.pingSentAt));
    entry.pingNonce = null;
    entry.finished  = true;
    reportDataResult(id, true, `data channel to ${dataPeerName(id)} works · ${rtt} ms`);
    endData(id);   // test over — signals the callee and tears our side down
  }
}

// One timer per session, replaced on every phase entry (see onDataStateEnter).
function clearDataTimer(id) {
  clearTimeout(dataTimers[id]);
  delete dataTimers[id];
}
function armDataTimer(id, ms) {
  clearDataTimer(id);
  dataTimers[id] = setTimeout(() => { delete dataTimers[id]; onDataTimeout(id); }, ms);
}

// What each phase's timeout means, and who tells the peer:
//   ringing      callee never answered — nothing to tell, the caller's own
//                timer (or its cancel) covers its side
//   calling      no answer — tell the callee to stop ringing (data:cancel)
//   negotiating/ connected but no result — tell the peer (data:end)
//   connected
// A session whose test already succeeded (finished) is only waiting on the
// peer's data:end to arrive; if that was lost, close quietly rather than
// report a failure for something that worked.
function onDataTimeout(id) {
  const d = state.contacts[id]?.data;
  if (!d || d.phase === "idle" || d.phase === "failed") return;
  const name  = dataPeerName(id);
  const phase = d.phase;

  if (dataConns[id]?.finished) {
    transition(id, { type: "idle_timeout" }, "data");
    return;
  }
  if (phase === "ringing") {
    reportDataResult(id, false, `data channel test request from ${name} expired`);
    transition(id, { type: "session_cancelled" }, "data");
    return;
  }
  reportDataResult(id, false, phase === "calling"
    ? `no answer from ${name}`
    : `couldn't connect to ${name} in time — a firewall/NAT may be blocking the direct path (there is no relay for data channels)`);
  sendDataPacket(id, phase === "calling" ? "data:cancel" : "data:end", d.sessionId);
  transition(id, { type: "idle_timeout" }, "data");
}

// Single place a result becomes visible: the in-page log and the toast.
function reportDataResult(id, ok, text) {
  if (ok) mlog.info(`DATA       ${text}`); else mlog.warn(`DATA       ${text}`);
  showDataToast(text, ok);
}

/* ══════════════════════════════════════════
   CONTACTS
══════════════════════════════════════════ */
async function addContact(name,shareableKey,save=true){
  if(!name||!shareableKey)return false;
  let x25519PublicKey,signPublicKey,relayWss=null;
  try{
    const parts=shareableKey.split(".");
    if(parts.length<2||parts.length>3)throw new Error();
    x25519PublicKey=base64ToRaw(parts[0]);
    signPublicKey=base64ToRaw(parts[1]);
    if(x25519PublicKey.length!==32||signPublicKey.length!==32)throw new Error();
    if(parts.length===3&&parts[2])relayWss=atob(parts[2]);
  }
  catch(e){return false;}
  // The relay segment of a key somebody handed us is a URL this client will open a
  // socket to — judged like any other relay hint (relayHintProblem, meshchat-lib.js).
  // A bad one is dropped, the contact is still added.
  if(relayWss){const problem=relayHintProblem(relayWss);if(problem){mlog.warn(`CONTACT    key carries a relay hint that was rejected (${problem}) — adding ${name} without it`);relayWss=null;}}
  const publicId=await deriveIdentityPublicId(x25519PublicKey,signPublicKey);
  if(publicId===state.publicId||state.contacts[publicId])return!!state.contacts[publicId];
  // encKey is derived via ECDH, not imported off the wire — this contact's
  // x25519PublicKey is public by design (it's what's in the QR code), but
  // the AES key it produces is the shared secret only WE and THEY can
  // compute, not anyone else holding this same shareable address. This
  // remains the LEGACY/fallback identity-level key even after the X4DH
  // wire-key work — see its own section further up for what supersedes
  // it per device pair once a session exists.
  const encKey=await deriveSharedAesKey(state.x25519Seed,x25519PublicKey);
  state.contacts[publicId]={name,publicId,shareableKey,encKey,x25519PublicKey,signPublicKey,messages:[],
    lastRelay:relayWss||null};
  if(save)await saveContacts();
  mlog.info(`CONTACT    added ${name}  ${pid(publicId)}${relayWss?" wss="+relayWss:""}`);
  renderContactList();
  return true;
}


/* ══════════════════════════════════════════
   EXPORT / IMPORT
══════════════════════════════════════════ */
async function exportBackup(passphrase) {
  const master    = await deriveMasterSecret(state.user, passphrase);
  const keys      = await hkdfExpand(master);
  const exportKey = await importEncKey(keys.backupKey);
  const blob      = await encryptObject(exportKey, serialiseContacts());
  const a         = Object.assign(document.createElement("a"), {
    // v = file format; kdf = identity-KDF generation the backup key came from (KDF_VERSION, meshchat-lib.js) — importBackup refuses any other
    href:     "data:application/json," + encodeURIComponent(JSON.stringify({ v: 2, kdf: KDF_VERSION, user: state.user, blob })),
    download: "meshchat-backup-" + Date.now() + ".json"
  });
  a.click();
  mlog.info("BACKUP     exported to file");
}

async function importBackup(file, passphrase) {
  const parsed    = JSON.parse(await file.text());
  if (!parsed.blob) throw new Error("invalid backup file");
  // Checked BEFORE the KDF: no point spending 512 MiB and seconds to fail a decrypt. A backup
  // from another KDF generation (or one without a `kdf` field) has a backup key this version
  // cannot derive from the passphrase.
  if (parsed.kdf !== KDF_VERSION) {
    const err = new Error("this backup was made under a different key derivation and can't be restored with this version");
    err.code = "kdf_version";
    throw err;
  }
  const master    = await deriveMasterSecret(parsed.user || state.user, passphrase);
  const keys      = await hkdfExpand(master);
  const importKey = await importEncKey(keys.backupKey);
  const plain     = await decryptObject(importKey, parsed.blob);
  if (typeof plain !== "object") throw new Error("backup data corrupt");
  const restored  = await deserialiseContacts(plain);
  // Same latent gap as the network backup/restore paths: a self entry in
  // here could carry a newer lastRelay (e.g. importing a file exported from
  // another device after it migrated). Rare and deliberate compared to the
  // automatic background paths, but the same mergeContactMeta call below
  // means it's exposed to the same situation, so check it too.
  const prevSelfRelay = state.contacts[state.publicId]?.lastRelay;
  let added = 0;
  for (const [id, contact] of Object.entries(restored)) {
    if (!state.contacts[id]) { state.contacts[id] = contact; added++; }
    else {
      mergeContactMeta(state.contacts[id], contact);
      state.contacts[id].messages = mergeMessages(state.contacts[id].messages, contact.messages);
      reconcileDeliveryStatus(state.contacts[id]);
      reconcileMissingDevices(state.contacts[id]);
    }
  }
  await saveContacts();
  mlog.info(`BACKUP     imported — +${added} contacts`);
  renderContactList();
  if (state.contacts[state.publicId]?.lastRelay !== prevSelfRelay) {
    mlog.info(`BACKUP     self relay changed via import — rebooting signal`);
    rebootSignal();
  }
}

async function commitMigration(url) {
  const me       = state.contacts[state.publicId];
  const oldRelay = me.lastRelay;
  const ts       = Date.now();
  me.prevRelay     = oldRelay;
  me.prevRelaySeen = ts;
  me.lastRelay     = url;
  me.lastRelaySeen = ts;
  await saveContacts();
  mlog.info(`MIGRATE    committed  ${oldRelay || "(none)"} → ${url}`);
  rebootSignal();
  notifyMigration(url, ts, oldRelay);

  if (oldRelay) {
    migrationLocked = true;
    setTimeout(() => drainOldRelay(oldRelay), MIGRATE_DRAIN_DELAY_MS);
  }
  closeContactAction();
}