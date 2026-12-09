/* ═════════════════════════════════════════════════════════════
   MESHCHAT — meshchat-lib.js
   Pure helper functions only: no DOM access, no `state` access,
   no network. Everything here takes its inputs as parameters and
   returns a value (or mutates an object passed in, e.g.
   updateRelay/mergeContactMeta). Loads first — gui.js and
   meshchat.js both depend on it existing.

   Load order: meshchat-lib.js → meshchat-gui.js → meshchat.js → statemachine.js
═══════════════════════════════════════════════════════════════ */

/* ── identity KDF: Argon2id (kdf-worker.js does the work) ──
   name + passphrase -> 32-byte master secret -> hkdfExpand -> the keys.
   The parameters are FIXED for every device, forever: they are part of the
   identity (change one and the same name+passphrase derives a different
   identity), so there is no per-device tuning and no "weaker on phones" mode.
   512 MiB is the price of making each guess cost an attacker 512 MiB of
   memory bandwidth instead of a few kB of ALU — see KDF_ATTACK_RATE. A device
   that cannot allocate it cannot log in (deriveMasterSecret -> code "oom").

   KDF_VERSION is the identity-derivation generation (2 = Argon2id). It rides
   in the Argon2 salt input and in the x25519/backup/signing HKDF labels
   (KDF_LABEL_PREFIX), so a name+passphrase derived under one generation can
   never land on the identity of another. Backup files and the remembered-login
   record carry it too (meshchat.js exportBackup/importBackup, meshchat-identity.js). The OTHER "meshchat-v1:" labels in
   this file (pairwise, device-endpoint, qr-intro, ephemeral-wrap, ...) name
   protocol domains, not the identity KDF, and deliberately stay as they are. */
const KDF_VERSION      = 2;
const KDF_LABEL_PREFIX = "meshchat-v" + KDF_VERSION + ":";
const ARGON2_PARAMS    = Object.freeze({ memoryKiB: 524288, iterations: 3, parallelism: 2, hashLength: 32 });   // 512 MiB, t=3, p=2
const KDF_WORKER_URL   = "./kdf-worker.js";

// What the strength meter assumes an attacker can do, in password guesses per
// second against ONE target (estimateCrackTimeBits). A deliberately generous,
// hand-estimated number, not a measurement: Argon2id at 512 MiB / t=3 moves
// ~3 GiB per guess, which is memory-bandwidth bound — a GPU with ~1 TB/s
// manages a few hundred guesses/s, so ~1e6/s is a cluster of a few thousand
// GPUs. It only labels the meter.
const KDF_ATTACK_RATE  = 1e6;

/* ── passphrase entropy model (login screen strength meter) ── */
function calcEntropy(pass) {
  let charset = 0;

  if (/[a-z]/.test(pass)) charset += 26;
  if (/[A-Z]/.test(pass)) charset += 26;
  if (/[0-9]/.test(pass)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(pass)) charset += 32;

  if (charset === 0) return 0;

  return pass.length * Math.log2(charset);
}

function usernameEntropy(user) {
  if (!user) return 0;

  const common = [
    "admin","test","user","root","guest",
    "bob","alice","administrator"
  ];

  if (common.includes(user.toLowerCase())) {
    return 4; // extremely weak effective entropy
  }

  return Math.log2(5000); // rough generic namespace estimate
}

function estimateCrackTimeBits(bits, rate = KDF_ATTACK_RATE) {
  const totalGuesses = Math.pow(2, bits);
  const seconds = totalGuesses / rate;

  const minute = 60;
  const hour = 3600;
  const day = 86400;
  const year = 31557600;

  let value, unit;

  if (seconds < minute) {
    value = seconds;
    unit = "seconds";
  } else if (seconds < hour) {
    value = seconds / minute;
    unit = "minutes";
  } else if (seconds < day) {
    value = seconds / hour;
    unit = "hours";
  } else if (seconds < year) {
    value = seconds / day;
    unit = "days";
  } else {
    value = seconds / year;
    unit = "years";
  }

  return { value, unit, seconds };
}

function linguisticPenalty(str) {
  if (!str) return 0;

  const s = str.toLowerCase();

  // common word / phrase indicators
  const commonPhrases = [
    "hello",
    "i am",
    "admin",
    "god",
    "this is",
    "very",
    "mellon",
    "password",
    "let me",
    "test",
    "qwerty",
    "please"
  ];

  let penalty = 0;

  for (const p of commonPhrases) {
    if (s.includes(p)) penalty += 8;
  }

  // repeated structure penalty
  const words = s.split(/\s+/);
  const unique = new Set(words);

  if (words.length > 0) {
    const repetitionRatio = 1 - (unique.size / words.length);
    penalty += repetitionRatio * 20;
  }

  return penalty;
}

/* ── ids / text / misc ── */

// pid(id) — unchanged: 8-char display truncation of a publicId/contactId,
// used everywhere as before.
//
// pid(id, { deviceId, endpointId }) — same base, optionally annotated with
// whichever of the two sub-ids is in scope at the call site. Deliberately
// TWO different separators, not one, because deviceId and endpointId are
// intentionally unlinkable (see deriveDeviceEndpointId) and a log line
// should never make them look like the same kind of thing:
//   "::EPID"  — endpointId, 4 chars. Reuses ADDR_SEP ("::"), the same
//               separator the wire's compound "id::endpointId" address
//               already uses (see buildAddress/parseAddress) and the one
//               server.py's short_addr() already renders in relay logs —
//               so a client log line reads the same way the server-side
//               log for the same packet would.
//   " DVID"   — deviceId, 4 chars, space-separated. deviceId never rides
//               on `to`/routing the way endpointId does, so it gets no
//               wire-format-flavored separator — this is purely a local
//               display convenience, not something that means anything
//               to the relay.
// Both are truncated to 4 chars — display-only disambiguation ("which of
// my 2-3 sessions is this"), not a full id; never compare/match on this
// output, only pid()/the untruncated id itself for that.
function pid(id, opts) {
  let s = id ? String(id).slice(0, 8) : "?";
  if (opts?.endpointId) s += ADDR_SEP + String(opts.endpointId).slice(0, 4);
  if (opts?.deviceId)   s += " "      + String(opts.deviceId).slice(0, 4);
  return s;
}

/* ── COMPOUND ADDRESSING — "id::endpointId" ──
   Mirrors server.py's parse_address()/build_address() exactly. `to` may
   carry an optional device-routing suffix, the same way a house number
   carries an optional unit letter: "1534" routes to the building,
   "1534b" to one specific unit inside it. Replaces the old separate
   toEndpoint field entirely — one field to send/read instead of two, and
   a human glancing at a packet or log line sees the whole routing story
   in one string.

   `from` deliberately never uses this — it's not a routing instruction,
   it's "who sent this", and the relay derives the true sender from the
   authed socket regardless of what's written there. Only `to` ever
   carries a unit.

   ADDR_SEP is "::" — base64url (every id in this app's charset) never
   contains ':', so the split is unambiguous with no escaping needed. */
const ADDR_SEP = "::";

function buildAddress(id, endpointId) {
  return endpointId ? `${id}${ADDR_SEP}${endpointId}` : id;
}

// "id" or "id::endpointId" -> { id, endpoint }, endpoint: null when
// there's no unit. Deliberately permissive on malformed input (returns
// { id: null, endpoint: null } rather than throwing) — callers that
// compare .id against state.publicId simply get a non-match, the same
// safe failure mode as any other malformed field on an incoming packet.
function parseAddress(addr) {
  if (typeof addr !== "string" || !addr) return { id: null, endpoint: null };
  if (addr.includes(ADDR_SEP)) {
    const parts = addr.split(ADDR_SEP);
    if (parts.length !== 2 || !parts[0] || !parts[1]) return { id: null, endpoint: null };
    return { id: parts[0], endpoint: parts[1] };
  }
  return { id: addr, endpoint: null };
}

function lerp(a, b, t) { return a + (b - a) * t; }

/* ══════════════════════════════════════════
   RELAY AUTH — what the possession proof signs (auth_v 2)
   The proof used to be a bare Ed25519 signature over whatever bytes the
   relay sent as its "nonce". That made every relay we ever connect to
   (our home relay, a contact's relay, a MIGRATE test target) a signing
   oracle for the identity key — the same key that signs every packet in
   this app. It is now a signature over a fixed layout:

     "meshchat-auth-v1" 00 | relayHost 00 | nonce(32) | x25519_pub(32)
       | ed25519_pub(32) | endpoint_id 00 | no_receive(1 byte)

   - label   : every packet signature in this app is over JSON text, which
               starts with "{" — an auth signature can therefore never
               verify as a packet signature, and nothing a relay sends can
               be steered into a packet-shaped signed message.
   - host    : the host WE dialed (authHostFromUrl on the socket's own URL),
               never anything from the challenge. A relay that forwards
               someone else's challenge to us gets a signature bound to
               ITS host, which the real relay rejects.
   - nonce   : fixed length — the relay chooses neither length nor content.
   - the rest: endpoint_id / no_receive travel in auth_init, which nothing
               protected; inside the signature they can't be swapped in
               transit.
   AUTH_LABEL versions this signed layout; AUTH_VERSION versions the whole
   handshake (auth_init carries it as auth_v; the old raw-nonce scheme was
   implicitly version 1). Mirrors server.py's build_auth_message exactly —
   any change here is a change there.
══════════════════════════════════════════ */
const AUTH_VERSION   = 2;
const AUTH_LABEL     = "meshchat-auth-v1";
const AUTH_NONCE_LEN = 32;

// Lowercase hostname, IPv6 brackets and a trailing dot stripped — the
// exact normalisation server.py's _norm_auth_host applies, so both sides
// feed identical bytes into the signed message. null if url doesn't parse.
function authHostFromUrl(url) {
  try {
    let h = new URL(url).hostname.toLowerCase();
    if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
    h = h.replace(/\.$/, "");
    return h || null;
  } catch { return null; }
}

function buildAuthMessage(relayHost, nonce, x25519Pub, ed25519Pub, endpointId, noReceive) {
  if (!relayHost) throw new Error("buildAuthMessage: no relay host");
  if (nonce.length !== AUTH_NONCE_LEN)                      throw new Error("buildAuthMessage: bad nonce length");
  if (x25519Pub.length !== 32 || ed25519Pub.length !== 32)  throw new Error("buildAuthMessage: bad key length");
  const enc   = new TextEncoder();
  const zero  = Uint8Array.of(0);
  const parts = [
    enc.encode(AUTH_LABEL), zero,
    enc.encode(relayHost),  zero,
    nonce, x25519Pub, ed25519Pub,
    enc.encode(endpointId || ""), zero,
    Uint8Array.of(noReceive ? 1 : 0),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/* ══════════════════════════════════════════
   CRYPTO
══════════════════════════════════════════ */
// Error whose .code says what went wrong: "oom" (the device could not allocate
// ARGON2_PARAMS.memoryKiB), "selftest" (the Argon2 build computes a wrong
// answer), "other". The GUI shows a dedicated message for "oom".
function kdfError(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}

// One Argon2id derivation in a throwaway Worker (kdf-worker.js has the protocol
// and the backend/self-test story). The worker is terminated the moment it
// answers, so the 512 MiB is released at once. No main-thread fallback if the
// Worker can't start: 512 MiB of Argon2 on the page thread would freeze it.
// onProgress(pct 0..100) fires only for the pure-JS backend (WASM has no
// progress); onBackend("wasm" | "js") fires once, before the work starts.
function runKdfWorker(password, salt, params, { onProgress, onBackend } = {}) {
  return new Promise((resolve, reject) => {
    let w;
    try { w = new Worker(KDF_WORKER_URL); }
    catch (e) { reject(kdfError("other", "could not start the key-derivation worker: " + e.message)); return; }
    const end = (settle, value) => { w.onmessage = w.onerror = w.onmessageerror = null; w.terminate(); settle(value); };
    w.onmessage = (ev) => {
      const m = ev.data || {};
      if      (m.type === "backend")  { try { onBackend && onBackend(m.backend); } catch (_) {} }
      else if (m.type === "progress") { try { onProgress && onProgress(m.pct); } catch (_) {} }
      else if (m.type === "done")     end(resolve, m.key);
      else if (m.type === "error")    end(reject, kdfError(m.kind || "other", m.message || "key derivation failed"));
    };
    // script failed to load (a missing kdf-worker.js comes back as index.html from the static server -> a syntax error here)
    w.onerror        = (ev) => { if (ev.preventDefault) ev.preventDefault(); end(reject, kdfError("other", "key-derivation worker failed: " + (ev.message || "could not load kdf-worker.js"))); };
    w.onmessageerror = () => end(reject, kdfError("other", "key-derivation worker sent an unreadable reply"));
    // buffers are transferred: the page keeps no copy of the passphrase bytes
    w.postMessage({ type: "derive", password, salt, params }, [password.buffer, salt.buffer]);
  });
}

// opts: { onProgress, onBackend } — see runKdfWorker. Rejects with .code "oom" | "selftest" | "other".
async function deriveMasterSecret(name, passphrase, opts = {}) {
  if (!crypto?.subtle) throw new Error("crypto.subtle unavailable — needs HTTPS or localhost");
  if (!passphrase) throw new Error("passphrase required");   // Argon2 (hash-wasm) refuses an empty password; every caller already checks
  const enc  = new TextEncoder();
  // salt = SHA-256(label + lowercased trimmed name): 32 bytes, per-name, public — same construction as v1, new label.
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(KDF_LABEL_PREFIX + name.toLowerCase().trim())));
  return runKdfWorker(enc.encode(passphrase), salt, ARGON2_PARAMS, opts);
}

async function hkdfExpand(master){
  const key=await crypto.subtle.importKey("raw",master,{name:"HKDF"},false,["deriveBits"]);
  const derive=async(label)=>new Uint8Array(await crypto.subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(32),info:new TextEncoder().encode(KDF_LABEL_PREFIX+label)},key,256));
  // x25519Seed replaces the old raw AES "encryptionKey" — this is now a DH
  // private scalar, never handed to anyone. What goes in the shareable
  // address is x25519.getPublicKey(x25519Seed), a genuine public key, not
  // a secret. See deriveSharedAesKey() below for what actually produces
  // the AES key now (ECDH output, per-contact, not this seed directly).
  const x25519Seed=await derive("x25519");
  const backupKey=await derive("backup");
  const signingKeySeed=await derive("signing");  // raw bytes now, not imported as HMAC
  // Local storage only (see STORE at the top of the storage section in
  // meshchat.js). backupKey also leaves the device — it encrypts the backup
  // blobs handed to contacts and the export file — so what merely sits in this
  // browser gets its own key: a leak of one never opens the other. The locator
  // seed names the localStorage entries; derived from the master secret, so the
  // key names are opaque and not linkable to the (public) publicId. Additive
  // labels: identity, publicId and every wire key are unchanged.
  const storageKeySeed=await derive("storage");
  const storageLocatorSeed=await derive("storage-locator");
  return{signingKeySeed,x25519Seed,backupKey,storageKeySeed,storageLocatorSeed};
}

// The four localStorage entry names, opaque: "mc." + base64url(SHA-256(seed ‖ name)[0:15]).
// 15 bytes -> 20 chars, no padding. Only the holder of the master secret can
// recompute them; the names say nothing about what is inside.
const STORE_NAMES = ["contacts", "sessions", "settings", "held"];
async function deriveStorageLocators(locatorSeed) {
  const out = {};
  for (const name of STORE_NAMES) {
    const nameBytes = new TextEncoder().encode(name);
    const buf = new Uint8Array(locatorSeed.length + nameBytes.length);
    buf.set(locatorSeed, 0); buf.set(nameBytes, locatorSeed.length);
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    out[name] = "mc." + rawToBase64(h.slice(0, 15));
  }
  return out;
}

// Single-key hash — used for DEVICE identity only (getOrCreateDeviceId），
// which derives a device id from a lone Ed25519 device pubkey with no
// paired X25519 key involved. NOT used for identity publicId anymore —
// see deriveIdentityPublicId() below, which binds two keys together and
// is what auth/contacts actually use.
async function derivePublicId(rawKey) {
  const hash = await crypto.subtle.digest("SHA-256", rawKey);
  return btoa(String.fromCharCode(...new Uint8Array(hash).slice(0, 12))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}

// Identity publicId — binds BOTH the X25519 and Ed25519 public keys into
// one hash. This is deliberate, not cosmetic: if publicId were derived
// from the X25519 key alone, someone could present a victim's real
// (public, no secret needed) x25519_pub alongside their OWN ed25519_pub,
// sign the server's auth challenge with their own Ed25519 private key,
// and the server would register their socket under the victim's
// publicId — they'd never be able to decrypt anything, but they could
// silently swallow everything routed to that identity. Hashing both
// keys together means the server can only derive one specific publicId
// from one specific (x25519, ed25519) pair, so there's no way to mix a
// stolen public key from one identity with a private key from another
// and land on someone else's publicId.
async function deriveIdentityPublicId(x25519PublicKey, ed25519PublicKey) {
  const combined = new Uint8Array(x25519PublicKey.length + ed25519PublicKey.length);
  combined.set(x25519PublicKey, 0);
  combined.set(ed25519PublicKey, x25519PublicKey.length);
  const hash = await crypto.subtle.digest("SHA-256", combined);
  return btoa(String.fromCharCode(...new Uint8Array(hash).slice(0, 12))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}

// Device routing ID — a SEPARATE derivation off the same device seed that
// produces deviceId, deliberately unlinkable from it. deviceId hashes a
// public Ed25519 key (something contacts see and use to build their device
// popover); endpointId is a raw HKDF output presented only to the relay,
// under its own info label. HKDF-SHA256 is a PRF, so knowing one output
// gives no leverage on the other without the seed itself — a relay
// operator who sees every endpointId that ever connects can't link any of
// them to a deviceId a contact might know, and a contact who only ever
// sees deviceId can't derive endpointId. That separation is what makes
// per-device relay routing ("bob::laptop") possible without handing the
// relay a durable identifier that doubles as a device fingerprint contacts
// would also recognise. Same seed as getOrCreateDeviceId — get-or-created
// together at login (see getOrCreateDeviceSeed in meshchat.js) since both
// need it at the same moment.
async function deriveDeviceEndpointId(deviceSeed) {
  const key  = await crypto.subtle.importKey("raw", deviceSeed, { name: "HKDF" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("meshchat-v1:device-endpoint") },
    key, 256
  );
  return btoa(String.fromCharCode(...new Uint8Array(bits).slice(0, 12))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}

// Stable reaction message ID: same sender + same target always → same ID.
// This makes mergeMessages naturally replace rather than duplicate reactions.
//
// IMPORTANT: this ID is stable across DIFFERENT reaction states — the
// same (myPublicId, targetMsgId) pair produces the same id whether the
// stored payload is a real emoji, a cleared reaction (emoji: null typed
// by the user), or the RECEIVED auto-ack (emoji: null, sent automatically
// on decrypt+verify — see protocol.md's Delivery Acknowledgement section).
// That's deliberate — it's what lets an emoji
// change/clear naturally replace the old value on merge instead of
// duplicating it. But it also means a "collision" on this id is a normal,
// expected event representing one of several genuinely different
// contents over time, NOT an error condition or a sign of an actual
// duplicate — see mergeMessages()'s dedup comment for why that matters
// for how collisions must be resolved.
async function deriveReactionId(myPublicId, targetMsgId) {
  const enc  = new TextEncoder();
  const hash = await crypto.subtle.digest("SHA-256", enc.encode("reaction:" + myPublicId + ":" + targetMsgId));
  return btoa(String.fromCharCode(...new Uint8Array(hash).slice(0, 12))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}

// Chunked: `String.fromCharCode(...raw)` throws a RangeError once raw is past
// the engine's argument limit (~100k on some mobile engines), which a media
// blob easily is. Output is identical to the old one-shot form.
function rawToBase64(raw) {
  let s = "";
  for (let i = 0; i < raw.length; i += 0x2000) s += String.fromCharCode.apply(null, raw.subarray ? raw.subarray(i, i + 0x2000) : raw.slice(i, i + 0x2000));
  return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}
function base64ToRaw(b64) { return Uint8Array.from(atob(b64.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0)); }

/* ── WIRE BYTE FIELDS (0.6.4) ──
   Binary fields on the wire (blob iv/data, sig, ek, ekPub, wrapped's iv/data)
   used to be JSON int arrays: ~3.6 chars per byte. They are now base64url
   strings: ~1.33 chars per byte. That is what lets a hybrid session propose
   fit the 4 KiB handshake frame cap and lets a 2 MiB frame carry roughly
   2.5x the media.
   b64e  bytes -> base64url, no padding.
   b64d  strict decode: alphabet [A-Za-z0-9_-] only, no padding, no stray
         whitespace, canonical (re-encodes to the same string). Throws.
   toBytes(x, len?)  THE reader for a wire byte field. Accepts EITHER form for
         now — a base64url string (what 0.6.4 sends) or an int array (what
         <= 0.6.3 sent) — and returns a Uint8Array, or throws. An int array
         must be a real Array of integers 0..255. `len`, if given, is the exact
         byte length required.
   Signatures are NOT affected by which form is on the wire: they cover
   JSON.stringify of the packet AS RECEIVED, so a verifier re-serialises the
   very form it got. Only the sender's choice of form changes the signed bytes.
   Auth packets (sig:auth_proof, the shareable address, the QR token) stay as
   they were. */
function b64e(bytes) { return rawToBase64(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes)); }
function b64d(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const out = base64ToRaw(s);
  if (rawToBase64(out) !== s) throw new Error("non-canonical base64url");
  return out;
}
function toBytes(x, len) {
  let out;
  if (typeof x === "string") out = b64d(x);
  else if (x instanceof Uint8Array) out = x;
  else if (Array.isArray(x)) {
    out = new Uint8Array(x.length);
    for (let i = 0; i < x.length; i++) {
      const v = x[i];
      if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error("bad byte array");
      out[i] = v;
    }
  } else throw new Error("not a byte field");
  if (len !== undefined && out.length !== len) throw new Error(`byte field is ${out.length} bytes, expected ${len}`);
  return out;
}
// Non-throwing form for validators: Uint8Array or null.
function tryBytes(x, len) { try { return toBytes(x, len); } catch (e) { return null; } }

// Plain byte-array -> hex string. Display-only helper (currently used by
// the packet inspector to render `sig` as a compact string instead of one
// JSON.stringify(..., null, 2) line per byte); doesn't touch any stored
// data, purely a rendering convenience.
function bytesToHex(arr) {
  return Array.from(arr).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function importEncKey(raw)  { return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt","decrypt"]); }
async function importSignKey(raw) { return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign","verify"]); }

async function compress(str) {
  const stream = new CompressionStream("gzip");
  const writer = stream.writable.getWriter();
  writer.write(new TextEncoder().encode(str));
  writer.close();
  return new Uint8Array(await new Response(stream.readable).arrayBuffer());
}
async function decompress(bytes) {
  const stream = new DecompressionStream("gzip");
  const writer = stream.writable.getWriter();
  writer.write(bytes);
  writer.close();
  return new TextDecoder().decode(await new Response(stream.readable).arrayBuffer());
}
/* ── ENVELOPE BINDING (AAD) ──
   A wire packet's { type, from, to } sit OUTSIDE its ciphertext, where the
   relay can rewrite them. Passing envelopeAad(type, from, to) as AES-GCM
   additionalData ties the ciphertext to exactly those three values: change
   any of them in transit and the GCM tag fails — the packet is dropped at
   decrypt, not shown with a warning. That is what stops a relay from
   retyping a packet (app:message -> app:burn), reflecting it back at its
   sender (from/to swapped) or redirecting it to another device (to's
   endpoint rewritten).
   Bound blobs carry a distinct version — encryptMessage v:2, encryptObject
   v:3 — and a decrypt that PASSES an aad requires exactly that version: a
   receiver that expects the binding never falls back to an unbound blob (a
   packet recorded before the binding existed can't be replayed in). Without
   an aad, a bound blob is refused too (it couldn't decrypt anyway).
   The array form is canonical and unambiguous (JSON string escaping), and
   the leading label keeps it disjoint from any other use of these bytes.
   Everything here that is NOT a wire packet — backup files, ephemeral wraps —
   stays unbound v1/v2 exactly as before. The local storage entries are bound
   too, but to their PURPOSE, not an envelope: aad = ["meshchat-store-v1", name]
   (storeAad in meshchat.js), so an entry cannot be swapped into another's slot. */
const ENV_LABEL = "meshchat-env-v1";
function envelopeAad(type, from, to) {
  for (const [name, v] of [["type", type], ["from", from], ["to", to]]) {
    if (typeof v !== "string" || !v) throw new Error(`envelopeAad: bad ${name}`);
  }
  return new TextEncoder().encode(JSON.stringify([ENV_LABEL, type, from, to]));
}

async function encryptObject(key, obj, aad) {
  const iv     = crypto.getRandomValues(new Uint8Array(12));
  const plain  = await compress(JSON.stringify(obj));
  const params = { name: "AES-GCM", iv };
  if (aad) params.additionalData = aad;
  const cipher = await crypto.subtle.encrypt(params, key, plain);
  return { v: aad ? 3 : 2, iv: b64e(iv), data: b64e(new Uint8Array(cipher)) };
}
async function decryptObject(key, payload, aad) {
  // v missing = v0 (legacy unversioned), v1 = AES-GCM plain JSON, v2 = AES-GCM + gzip,
  // v3 = v2 + envelope-bound (AAD) — see ENV_LABEL above
  if (payload.v !== undefined && payload.v > 3) throw new Error(`unsupported object version v${payload.v}`);
  if (aad) { if (payload.v !== 3) throw new Error(`object v${payload.v} lacks envelope binding`); }
  else if (payload.v === 3)        throw new Error("object v3 needs its envelope binding to decrypt");
  const params = { name: "AES-GCM", iv: toBytes(payload.iv, 12) };
  if (aad) params.additionalData = aad;
  const raw  = await crypto.subtle.decrypt(params, key, toBytes(payload.data));
  const text = (payload.v === 2 || payload.v === 3)
    ? await decompress(new Uint8Array(raw))
    : new TextDecoder().decode(raw);
  return JSON.parse(text);
}

async function encryptMessage(recipientEncKey, payload, aad) {
  const iv     = crypto.getRandomValues(new Uint8Array(12));
  const params = { name: "AES-GCM", iv };
  if (aad) params.additionalData = aad;   // envelope-bound — see ENV_LABEL / envelopeAad
  const cipher = await crypto.subtle.encrypt(params, recipientEncKey, new TextEncoder().encode(JSON.stringify(payload)));
  return { v: aad ? 2 : 1, iv: b64e(iv), data: b64e(new Uint8Array(cipher)) };
}

// THE fix — replaces "AES key handed out in the QR code" with a real
// X25519 static-static ECDH: two identities each combine their OWN
// private scalar with the OTHER's public key and land on the same
// shared secret, which nobody who only has one side's public key can
// compute. HKDF over the raw ECDH output (never used directly as key
// material) yields the actual AES-256-GCM key.
//
// Self-case (talking to your own identity, e.g. multi-device sync) is
// not special-cased: X25519(myPriv, myPub) is a well-defined DH
// operation and every device holding the same identity seed derives the
// identical result, so state.encKey is produced by this same function.
//
// Static-static means this same key is reused for every message between
// this pair, forever (barring a passphrase change) — this fixes the
// pairwise-separation bug (every contact no longer shares one AES key),
// it does NOT add forward secrecy by itself. As of the X4DH wire-key
// work below, this is now the FALLBACK key for a device pair that hasn't
// (yet, or ever) completed an X4DH session — it is no longer necessarily
// the key actual traffic rides on once a session exists. See
// the R1 chain ratchet below (deriveChainGen) and meshchat.js's
// sendFannedX4DH/decryptIncomingMessage for what supersedes it per device pair.
async function deriveSharedAesKey(myX25519Seed, theirX25519PublicKey) {
  const shared = x25519.getSharedSecret(myX25519Seed, theirX25519PublicKey);
  const hkdfKey = await crypto.subtle.importKey("raw", shared, { name: "HKDF" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("meshchat-v1:pairwise") },
    hkdfKey, 256
  );
  return importEncKey(new Uint8Array(bits));
}

function verifyBlob(blob,sig,contactSignPublicKey){
  try{
    const bytes=new TextEncoder().encode(JSON.stringify(blob));
    return ed25519.verify(toBytes(sig, 64),bytes,contactSignPublicKey);
  }catch(e){
    return false;
  }
}

/* ══════════════════════════════════════════
   X4DH — pure crypto primitives (see X4DH.md)
   Session establishment's root-key derivation. Pure functions only, same
   rule as the rest of this file — no state access, no network. The
   state-touching half (signing, pending-proposal tracking, session
   storage, send/receive handlers, and now the wire-key cache) lives in
   meshchat.js's own X4DH section.
══════════════════════════════════════════ */

// Generic HKDF (Extract-then-Expand, one crypto.subtle.deriveBits call) —
// a reusable building block for X4DH's two-stage root derivation below.
// Deliberately NOT used to refactor hkdfExpand/deriveSharedAesKey/
// deriveDeviceEndpointId above — those are existing, working, unrelated
// derivations; unifying them onto one shared helper is a separate
// cleanup, not part of landing X4DH.
async function hkdfBits(saltBytes, ikmBytes, infoStr, lengthBits = 256) {
  const key  = await crypto.subtle.importKey("raw", ikmBytes, { name: "HKDF" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: new TextEncoder().encode(infoStr) },
    key, lengthBits
  );
  return new Uint8Array(bits);
}

const X4DH_INFO_ROOT    = "MeshChat-X4DH-v1/root";
const X4DH_INFO_ROOT_V3 = "MeshChat-X4DH-v1/root-v3"; // hybrid (ML-KEM-768), 0.7.1
// New — wire-message key domain separation. Distinct label from both root
// stages above, same "fixed, ASCII-only literal" rule X4DH.md §6.1 already
// states for every HKDF info string in this codebase (a label that has to
// byte-for-byte match across implementations is the wrong place for
// anything that could silently mis-encode).
const X4DH_INFO_WIRE    = "MeshChat-X4DH-v1/wire-message";

// X4DH.md §6.1 — Stage 1, offline-usable. Salted with 32 zero bytes,
// same "no prior shared secret yet" convention deriveSharedAesKey above
// already uses. dh1/dh2 are raw X25519 shared-secret Uint8Arrays.
async function deriveX4DHRootStage1(dh1, dh2) {
  const ikm = new Uint8Array(dh1.length + dh2.length);
  ikm.set(dh1, 0);
  ikm.set(dh2, dh1.length);
  return hkdfBits(new Uint8Array(32), ikm, X4DH_INFO_ROOT);
}

// X4DH.md §6.1 — Stage 2, the online upgrade. RK0 itself becomes the
// salt here, rather than re-deriving from all four DH outputs combined —
// this is what makes the upgrade read as the ratchet's first real step
// rather than a special bootstrap-only formula (see §6.1's own comment
// for why that distinction matters, and §7.1 for why this means BOTH
// sides compute RK0 as a genuine intermediate, not just Alice).
async function deriveX4DHRootStage2(rk0, dh3, dh4, kem /* { ss, pub, ct } — required */) {
  if (!kem) throw new Error("X4DH stage 2 needs the ML-KEM secret — there is no classical derivation any more");
  // Hybrid stage 2 (0.7.1) — ML-KEM-768 shared secret joins the IKM, plus a
  // transcript hash binding the exact kemPub and kemCt used. The hash lives
  // in the IKM, not in `info`, because info strings stay fixed ASCII literals.
  const th = new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytesKEM(kem.pub, kem.ct)));
  const ikm = concatBytesKEM(dh3, dh4, kem.ss, th);
  return hkdfBits(rk0, ikm, X4DH_INFO_ROOT_V3);
}

function concatBytesKEM(...parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// ML-KEM-768 wrappers (vendored noble-mlkem.js → window.mlkem). Strict length
// checks everywhere: decapsulation uses implicit rejection and never throws on
// a bad ciphertext, so length/shape errors are the only thing we can catch here.
const KEM_PK_LEN = 1184, KEM_SK_LEN = 2400, KEM_CT_LEN = 1088, KEM_SS_LEN = 32;
function kemKeygen() {
  const { publicKey, secretKey } = mlkem.ml_kem768.keygen();
  if (publicKey.length !== KEM_PK_LEN || secretKey.length !== KEM_SK_LEN) throw new Error("kem keygen: bad length");
  return { pub: publicKey, sk: secretKey };
}
// Throws on a malformed public key (noble checks the modulus on encapsulate).
function kemEncap(pub) {
  if (!(pub instanceof Uint8Array) || pub.length !== KEM_PK_LEN) throw new Error("kem encap: bad pub length");
  const { cipherText, sharedSecret } = mlkem.ml_kem768.encapsulate(pub);
  if (cipherText.length !== KEM_CT_LEN || sharedSecret.length !== KEM_SS_LEN) throw new Error("kem encap: bad output length");
  return { ct: cipherText, ss: sharedSecret };
}
function kemDecap(ct, sk) {
  if (!(ct instanceof Uint8Array) || ct.length !== KEM_CT_LEN) throw new Error("kem decap: bad ct length");
  if (!(sk instanceof Uint8Array) || sk.length !== KEM_SK_LEN) throw new Error("kem decap: bad sk length");
  const ss = mlkem.ml_kem768.decapsulate(ct, sk);
  if (ss.length !== KEM_SS_LEN) throw new Error("kem decap: bad output length");
  return ss;
}

/* ══════════════════════════════════════════
   R1 — SYMMETRIC CHAIN RATCHET (0.8.0), pure primitives (see X4DH.md)
   A session root (RK0 or RK1 — one "generation") is expanded ONCE into:
     aux            a static AES-256 key, the old per-session wire key. Used only
                    by traffic that carries no chain header (self-backup pushes
                    and their acks) — see known-limitations.md. NOT used for
                    app:message content any more.
     ck.i2r, ck.r2i the two chain keys, one per direction (initiator -> responder
                    and back). Directions are separate chains because a shared
                    chain would have both sides spending the same positions.
     tk.i2r, tk.r2i a tag key per direction (below).
   after which the caller DELETES the root: whoever later reads the stored session
   must not be able to re-derive keys that were already used and deleted.

   Each chain advances like the Signal symmetric ratchet:
     MK_i     = HMAC-SHA256(CK_i, 0x01)   one message key, used once, then deleted
     CK_i+1   = HMAC-SHA256(CK_i, 0x02)   the old chain key is overwritten
   so a stored chain key can produce only messages that have NOT been sent yet.

   Wire header { g, i, t } rides on the blob (v:3), outside the ciphertext:
     g  generation (0 = RK0, 1 = RK1), i  chain position,
     t  tag = first 6 bytes of HMAC(tk, i) — a per-message value only the two
        ends of THIS chain can compute. It lets the receiver pick the session
        among all it holds without trial decryption, and it means a forged packet
        (no tk) cannot make us derive up to CHAIN_MAX_FORWARD chain steps. It tells
        a relay nothing: it differs for every message, so it links nothing —
        unlike a per-session id, which would reveal which device sent what.
   (g, i) are bound into the AES-GCM AAD together with [type, from, to] (chainAad),
   and the whole blob — header included — is covered by the envelope signature. */
const R1_INFO_CHAIN = Object.freeze({ i2r: "MeshChat-R1-v1/chain/i2r", r2i: "MeshChat-R1-v1/chain/r2i" });
const R1_INFO_TAG   = Object.freeze({ i2r: "MeshChat-R1-v1/tag/i2r",   r2i: "MeshChat-R1-v1/tag/r2i"   });
const R1_AAD_LABEL  = "meshchat-chain-v1";
const R1_TAG_BYTES  = 6;
const R1_INDEX_MAX  = 0x7fffffff;
const R2_AAD_LABEL  = "meshchat-chain-v2";   // generation-1 blobs (the R2 header also binds dh and pn)
const R2_DH_B64_LEN = 43;                    // a 32-byte X25519 key in unpadded base64url

// aux + both chains' keys, from one root. Plain byte arrays; the caller decides what to keep.
async function deriveChainGen(rootBytes) {
  const z = new Uint8Array(32);
  const [aux, ci, cr, ti, tr] = await Promise.all([
    hkdfBits(z, rootBytes, X4DH_INFO_WIRE),
    hkdfBits(z, rootBytes, R1_INFO_CHAIN.i2r), hkdfBits(z, rootBytes, R1_INFO_CHAIN.r2i),
    hkdfBits(z, rootBytes, R1_INFO_TAG.i2r),   hkdfBits(z, rootBytes, R1_INFO_TAG.r2i),
  ]);
  return { aux, ck: { i2r: ci, r2i: cr }, tk: { i2r: ti, r2i: tr } };
}

// One chain step: the message key for this position and the NEXT chain key.
async function chainStep(ckBytes) {
  const key = await importSignKey(ckBytes);
  const [mk, next] = await Promise.all([
    crypto.subtle.sign("HMAC", key, new Uint8Array([1])),
    crypto.subtle.sign("HMAC", key, new Uint8Array([2])),
  ]);
  return { mk: new Uint8Array(mk), next: new Uint8Array(next) };
}

function chainIndexOk(i) { return Number.isInteger(i) && i >= 0 && i <= R1_INDEX_MAX; }

async function chainTag(tkBytes, i) {
  if (!chainIndexOk(i)) throw new Error("chainTag: bad index");
  const key = await importSignKey(tkBytes);
  const msg = new Uint8Array(4);
  new DataView(msg.buffer).setUint32(0, i);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  return b64e(mac.slice(0, R1_TAG_BYTES));
}

// AAD of a chain blob: the envelope binding (type/from/to — see envelopeAad) plus
// the header's generation and position, so none of them can be changed in transit.
function chainAad(type, from, to, g, i, dh, pn) {
  for (const [name, v] of [["type", type], ["from", from], ["to", to]]) {
    if (typeof v !== "string" || !v) throw new Error(`chainAad: bad ${name}`);
  }
  if ((g !== 0 && g !== 1) || !chainIndexOk(i)) throw new Error("chainAad: bad header");
  if (g === 0) return new TextEncoder().encode(JSON.stringify([R1_AAD_LABEL, type, from, to, g, i]));
  // generation 1 (R2): the ratchet key and the previous chain's length are bound too — a relay
  // that swaps `dh` would otherwise steer the receiver into a DH step with a key of its choosing
  if (typeof dh !== "string" || dh.length !== R2_DH_B64_LEN || !chainIndexOk(pn)) throw new Error("chainAad: bad ratchet header");
  return new TextEncoder().encode(JSON.stringify([R2_AAD_LABEL, type, from, to, g, i, dh, pn]));
}

// The header as it must look on the wire, or null. Strict: nothing extra, exact shapes.
//   generation 0 (RK0, symmetric chain only):   { g:0, i, t }
//   generation 1 (RK1, R2 double ratchet):      { g:1, i, t, dh, pn }
//     dh  the sender's CURRENT ratchet public key (X25519, 32 bytes, base64url) — changes whenever the
//         sender starts a new chain, which is what tells the receiver to take a DH step
//     pn  how many messages the sender's PREVIOUS chain had (the receiver keeps keys for the ones it
//         has not seen yet before it moves on)
function parseChainHeader(h) {
  if (!h || typeof h !== "object" || Array.isArray(h)) return null;
  const keys = Object.keys(h);
  if (!("g" in h) || !("i" in h) || !("t" in h)) return null;
  if ((h.g !== 0 && h.g !== 1) || !chainIndexOk(h.i)) return null;
  if (typeof h.t !== "string" || h.t.length !== Math.ceil(R1_TAG_BYTES * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(h.t)) return null;
  if (h.g === 0) return keys.length === 3 ? { g: 0, i: h.i, t: h.t } : null;
  if (keys.length !== 5 || !("dh" in h) || !("pn" in h)) return null;
  if (typeof h.dh !== "string" || h.dh.length !== R2_DH_B64_LEN || !/^[A-Za-z0-9_-]+$/.test(h.dh)) return null;
  if (!chainIndexOk(h.pn)) return null;
  let canon = false;
  try { canon = b64e(base64ToRaw(h.dh)) === h.dh; } catch (e) {}
  if (!canon) return null;   // one public key must have exactly one spelling: dh is compared as a string
  return { g: 1, i: h.i, t: h.t, dh: h.dh, pn: h.pn };
}

// v:3 = chain message. A chain blob is always bound (it has no unbound form).
async function encryptChainMessage(mkBytes, payload, hdr, aad) {
  const key    = await importEncKey(mkBytes);
  const iv     = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key,
    new TextEncoder().encode(JSON.stringify(payload)));
  const h = hdr.g === 1 ? { g: 1, i: hdr.i, t: hdr.t, dh: hdr.dh, pn: hdr.pn } : { g: hdr.g, i: hdr.i, t: hdr.t };
  return { v: 3, h, iv: b64e(iv), data: b64e(new Uint8Array(cipher)) };
}
async function decryptChainMessage(mkBytes, blob, aad) {
  if (!blob || blob.v !== 3) throw new Error("not a chain blob");
  const key   = await importEncKey(mkBytes);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: toBytes(blob.iv, 12), additionalData: aad }, key, toBytes(blob.data));
  return JSON.parse(new TextDecoder().decode(plain));
}

/* ══════════════════════════════════════════
   R2 — DH RATCHET (0.9.0), pure primitives (see X4DH.md)
   Generation 1 (RK1) is a Double Ratchet on top of R1's symmetric chains. Generation 0
   (RK0) stays exactly the R1 symmetric-only construction — it is the short-lived bridge
   until RK1 exists, and has no DH step.

   From the gen-1 root:
     aux          static AES key, self-backup traffic only (unchanged from R1)
     rr           the ROOT-RATCHET key (starts as a root-derived value, then evolves)
     tk.i2r/r2i   the tag key of the FIRST chain in each direction
   and then the root is deleted, as in R1.

   A DH STEP starts a new chain in one direction. The sender makes a fresh X25519 pair, and
     (rr', ck, ntk) = HKDF(salt = rr, ikm = DH(fresh priv, peer's latest ratchet pub), 96 bytes)
   rr' replaces rr, ck is the new chain's first chain key, ntk is the TAG KEY OF THE CHAIN AFTER
   THIS ONE in the same direction. The receiver runs the identical step with the roles of the keys
   swapped, so both sides arrive at the same (rr', ck, ntk).

   Why ntk matters: a chain's tag key is known to both ends one step BEFORE the chain exists (it
   came out of the previous step in that direction — or from the root, for the first). So a packet
   that opens a new chain can be recognised by its tag alone, before any DH is computed: a forged
   packet (no tag key) costs one HMAC, never a DH or KDF run. Only a tag match leads to a step.

   Alternation: a side steps only after it has RECEIVED a new chain from the other (never twice
   in a row), so the receiver only ever sees "same chain", "the next chain" or a late packet from
   an older chain. The initiator opens the first chain the moment the ack lands (it knows the
   responder's first ratchet key — the ack's ephemeral). The responder holds that ephemeral as its
   first ratchet key and has no send chain until it has heard from the initiator.

   Header { g:1, i, t, dh, pn } — see parseChainHeader. Everything in it is bound into the AES-GCM
   AAD (chainAad) and covered by the envelope signature.

   NOT post-quantum: the DH steps are X25519. Recorded traffic keeps the ML-KEM protection of RK1,
   but healing after a state compromise is classical until the sparse ML-KEM step (R3). */
const R2_INFO = Object.freeze({
  rr:   "MeshChat-R2-v1/root-ratchet",
  tag:  Object.freeze({ i2r: "MeshChat-R2-v1/tag0/i2r", r2i: "MeshChat-R2-v1/tag0/r2i" }),
  step: "MeshChat-R2-v1/dh-step",
});

// The gen-1 equivalent of deriveChainGen: aux, the root-ratchet key and the first tag keys.
// There are no chain keys here — the first chain of each direction comes out of a DH step.
async function deriveRatchetGen1(rootBytes) {
  const z = new Uint8Array(32);
  const [aux, rr, ti, tr] = await Promise.all([
    hkdfBits(z, rootBytes, X4DH_INFO_WIRE),
    hkdfBits(z, rootBytes, R2_INFO.rr),
    hkdfBits(z, rootBytes, R2_INFO.tag.i2r), hkdfBits(z, rootBytes, R2_INFO.tag.r2i),
  ]);
  return { aux, rr, tk: { i2r: ti, r2i: tr } };
}

// One DH step's key schedule: (rr, dhOut) -> the next root-ratchet key, the new chain's first
// chain key, and the tag key of the chain after it. dhOut is the raw X25519 output.
async function ratchetKdf(rrBytes, dhOut) {
  const out = await hkdfBits(rrBytes, dhOut, R2_INFO.step, 768);
  return { rr: out.slice(0, 32), ck: out.slice(32, 64), ntk: out.slice(64, 96) };
}
// One-shot restore-push wrap key (meshchat.js's restore-token work, step
// 4) — HKDF over a single ephemeral-to-ephemeral X25519 DH output, its own
// domain-separation label, distinct from every other HKDF info string in
// this file. Deliberately NOT an X4DH session key: there is no root key,
// no epoch, nothing persisted anywhere. The caller derives this once per
// restore attempt from a DH it just computed, uses it to wrap or unwrap
// exactly one blob, then both sides' ephemeral private keys go out of
// scope. See meshchat.js's pendingRestoreEk section for the protocol this
// supports — a just-wiped device has a brand-new deviceId and can't have
// bootstrapped a real X4DH session for this pair yet, and this only ever
// needs to protect one exchange, not stand up a reusable one.
async function deriveRestoreWrapKey(sharedSecret) {
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, { name: "HKDF" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("meshchat-v1:restore-wrap") },
    hkdfKey, 256
  );
  return importEncKey(new Uint8Array(bits));
}
// One-shot ephemeral wrap key — HKDF over a single ephemeral-to-ephemeral
// X25519 DH output, its own domain-separation label, distinct from every
// other HKDF info string in this file. Deliberately NOT an X4DH session
// key: there is no root key, no epoch, nothing persisted anywhere. The
// caller derives this once per handshake attempt from a DH it just
// computed, uses it to wrap or unwrap exactly one blob, then both sides'
// ephemeral private keys go out of scope. Shared by two independent
// meshchat.js mechanisms that otherwise have nothing to do with each
// other — the restore-push wrap (pendingRestoreEk) and the contact
// backup-push wrap (pendingBackupEk) — since the primitive itself (wrap
// one blob under a fresh, disposable ephemeral DH) is identical between
// them; only which handshake generates the ephemerals differs.
async function deriveEphemeralWrapKey(sharedSecret) {
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, { name: "HKDF" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("meshchat-v1:ephemeral-wrap") },
    hkdfKey, 256
  );
  return importEncKey(new Uint8Array(bits));
}

// Fresh, one-time X25519 ephemeral keypair (EK). Generated the same way
// device seeds already are (crypto.getRandomValues(32)) rather than
// reaching for a noble-curves-specific "randomPrivateKey" export whose
// availability isn't already relied on elsewhere in this codebase —
// x25519.getPublicKey() only needs 32 random bytes (clamped internally),
// same as every other X25519 private scalar here.
function generateX25519Ephemeral() {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  const pub  = x25519.getPublicKey(priv);
  return { priv, pub };
}

/* ══════════════════════════════════════════
   LIVE (ONE-WAY) QR — pure helpers (see meshchat.js's LIVE QR section)
   A live QR is the normal shareable address plus a one-time token:
       <x25519>.<sign>[.<relay>]~<token>
   The token is base64url of QR_TOKEN_BYTES random bytes. "~" is neither in
   base64url nor the "." the address itself is joined with, so the split is
   unambiguous — and an old client that is handed one fails addContact's
   base64 parse and adds nothing, rather than misreading it.

   The token is NEVER transmitted. It is mixed into the key the scanner's
   introduction is encrypted under (deriveIntroWrapKey), so a packet only
   decrypts for someone who actually saw the QR — and neither the relay nor
   a later key compromise ever sees it on the wire.
══════════════════════════════════════════ */
const QR_TOKEN_SEP   = "~";
const QR_TOKEN_BYTES = 16;                            // 128-bit one-time secret
const QR_TOKEN_RE    = /^[A-Za-z0-9_-]{22}$/;         // base64url(16 bytes), unpadded
const QR_INTRO_INFO  = "meshchat-v1:qr-intro";        // own HKDF domain, distinct from every other label in this file

function formatOneWayKey(shareableKey, tokenB64) {
  return shareableKey + QR_TOKEN_SEP + tokenB64;
}

// Pasted/scanned text -> { key, token }. token is null for a plain address.
// A malformed token yields { key: null, token: null } — never a plain-key
// fallback, so a mangled live QR can't half-work as an ordinary add.
function parseOneWayKey(text) {
  const t = String(text || "").trim();
  const i = t.indexOf(QR_TOKEN_SEP);
  if (i < 0) return { key: t, token: null };
  const key = t.slice(0, i), token = t.slice(i + 1);
  if (!key || !QR_TOKEN_RE.test(token)) return { key: null, token: null };
  return { key, token };
}

// Shareable address -> { x25519PublicKey, signPublicKey, relayWss } or null.
// Same rules addContact applies inline (2–3 dot-separated segments, two
// 32-byte keys, optional base64 relay URL) — kept separate so the live-QR
// code can validate an address WITHOUT creating a contact first.
function parseShareableKey(key) {
  try {
    const parts = String(key).split(".");
    if (parts.length < 2 || parts.length > 3) return null;
    const x25519PublicKey = base64ToRaw(parts[0]);
    const signPublicKey   = base64ToRaw(parts[1]);
    if (x25519PublicKey.length !== 32 || signPublicKey.length !== 32) return null;
    const relayWss = (parts.length === 3 && parts[2]) ? atob(parts[2]) : null;
    return { x25519PublicKey, signPublicKey, relayWss };
  } catch { return null; }
}

// Key an introduction is encrypted under: HKDF(salt = token, ikm = X25519
// (scanner's ephemeral, shower's static)). Without the token the packet is
// undecryptable, so the AES-GCM tag check IS the token check — no secret is
// ever compared in the clear or sent anywhere.
async function deriveIntroWrapKey(sharedSecret, tokenBytes) {
  return importEncKey(await hkdfBits(tokenBytes, sharedSecret, QR_INTRO_INFO));
}

/* ══════════════════════════════════════════
   HELPERS
══════════════════════════════════════════ */
/* ── RELAY HINT SHAPE ──
   A relay hint is a URL a CONTACT chose (inside a signed message, a migrate
   notice, or the key they handed us), and this client will open a WebSocket to
   it. Signature checks decide WHO may steer our traffic; they say nothing about
   WHERE. A WebSocket handshake is an ordinary HTTP GET with the URL's own path
   and query, so "wss://" is not the only thing a hostile hint can do: observed
   in Chromium, ws://127.0.0.1:PORT/admin/stop?x=1 reaches a local HTTP service
   as exactly `GET /admin/stop?x=1` — from an https page too, because loopback is
   exempt from mixed-content blocking (a LAN address is not: that throws). The
   WebSocket constructor is also no validator: it takes http://, and it takes
   user:pw@host. This is where a hint's shape is judged; updateRelay applies it
   to every hint path (messages, hello, migrate, restore, backup merge), and
   addContact to the relay segment of a pasted key.

   Always: a string of printable ASCII (IDN hosts arrive as punycode), at most
   RELAY_HINT_MAX_LEN, ws: or wss:, no credentials, no fragment, a host.
   STRICT (the default, and always on an https page): wss: only, and the host
   must be a public DNS name or public IPv4 literal — no localhost, single-label
   names, local-only suffixes, private/loopback/link-local/reserved IPv4, or any
   IPv6 literal. The hostname is judged AFTER the URL parser has normalised it,
   so 2130706433 / 0x7f.1 / 017700000001 are seen as the 127.0.0.1 they are.
   Loose: only on a page served over plain http (local development), where ws:
   and LAN hosts are what a dev setup is made of.
   What no client-side rule can see: a public-looking DNS name whose A record
   points inside the network. */
const RELAY_HINT_MAX_LEN = 512;
const RELAY_HINT_LOCAL_SUFFIX_RE = /(^|\.)(localhost|local|localdomain|internal|intranet|lan|home|corp|home\.arpa)$/;
const NON_PUBLIC_IPV4 = [   // [base, prefix bits]
  [[0,0,0,0],8], [[10,0,0,0],8], [[100,64,0,0],10], [[127,0,0,0],8], [[169,254,0,0],16],
  [[172,16,0,0],12], [[192,0,0,0],24], [[192,0,2,0],24], [[192,168,0,0],16], [[198,18,0,0],15],
  [[198,51,100,0],24], [[203,0,113,0],24], [[224,0,0,0],4], [[240,0,0,0],4],
];
function isPublicIPv4(o) {
  const n = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  return !NON_PUBLIC_IPV4.some(([b, bits]) => {
    const base = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
    return (n & mask) === (base & mask);
  });
}
function relayHintProblem(url, strict = !(typeof location !== "undefined" && location.protocol === "http:")) {
  if (typeof url !== "string" || !url || url.length > RELAY_HINT_MAX_LEN) return "empty, not a string, or too long";
  if (/[^\x21-\x7e]/.test(url)) return "control, space or non-ASCII character";
  let u;
  try { u = new URL(url); } catch (e) { return "unparseable"; }
  if (u.protocol !== "wss:" && u.protocol !== "ws:") return "not ws:// or wss://";
  if (u.username || u.password) return "credentials in URL";
  if (u.hash) return "fragment in URL";
  if (!u.hostname) return "no host";
  if (!strict) return null;
  if (u.protocol !== "wss:") return "plain ws:// (only wss:// is accepted here)";
  const h = u.hostname.toLowerCase().replace(/\.$/, "");
  if (h.startsWith("[")) return "IPv6 literal";
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) return isPublicIPv4(v4.slice(1).map(Number)) ? null : "non-public IP address";
  if (!h.includes(".")) return "single-label host";
  if (RELAY_HINT_LOCAL_SUFFIX_RE.test(h)) return "local-only host name";
  return null;
}

function updateRelay(contact, wss, ts) {
  if (wss && (ts || 0) > (contact.lastRelaySeen || 0)) {
    // Shape first, and a refusal touches NOTHING — in particular not
    // lastRelaySeen, or a rejected hint with a fresh ts would shut out the
    // genuine one that follows.
    const problem = relayHintProblem(wss);
    if (problem) {
      if (typeof mlog !== "undefined") mlog.warn(`RELAY      hint rejected (${problem})  ${String(wss).slice(0, 80)}`);
      return;
    }
    contact.lastRelay     = wss;
    contact.lastRelaySeen = ts || Date.now();
  }
}

// selectRetainedMessages(messages, n) — chooses which messages survive
// local persistence (serialiseContacts' retention cap / getLast's sync
// window), keyed on actual recency (ts, id) rather than array position.
//
// Before causal splicing existed, contact.messages was always kept in
// strict (ts, id) order, so "last n array elements" and "n most recent
// messages" were the same statement — a plain slice(-n) was correct.
// mergeMessages' ack-pointer splice (see its own comment) can now move a
// message far from its timestamp-sorted position — a message can sit
// well before messages that are chronologically newer than it, if it's
// someone's causal parent. A positional slice(-n) after that splice can
// therefore silently keep old messages and drop newer ones, or split a
// message from the parent its ackDeviceId/ackN points at — which then
// silently reverts to timestamp ordering on the next merge (see
// mergeMessages: an ack pointer that resolves to nothing in the merged
// set just gets no edge), with no way to ever recover the missing parent
// since there's no wire-level backfill (see Roadmap.md).
//
// Fix: select the n most recent messages by (ts, id) — never by position
// — then do one pass rescuing each kept message's direct ack-target if it
// exists elsewhere in the full set, so a still-known parent doesn't get
// severed purely for falling just outside the recency window. NOT a full
// transitive closure — a rescued parent's own parent is not chased. Ack
// chains here are shallow in practice (each message points at whichever
// single device/n was freshest when it was composed, not a long
// lineage), and anything unresolvable after one hop already degrades
// gracefully via mergeMessages' existing fallback.
//
// Finally, filter the ORIGINAL array down to the surviving ids — this
// preserves whatever causal order mergeMessages already established
// among the kept messages, rather than re-deriving it here.
function selectRetainedMessages(messages, n) {
  if (!Array.isArray(messages) || messages.length <= n) return messages || [];

  const byId = new Map(messages.map(m => [m.id, m]));
  const byDeviceN = new Map();
  for (const m of messages) {
    if (m.deviceId && m.n != null) byDeviceN.set(`${m.deviceId}:${m.n}`, m.id);
  }

  const byRecency = [...messages].sort((a, b) =>
    (b.ts - a.ts) || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
  const keep = new Set(byRecency.slice(0, n).map(m => m.id));

  for (const id of Array.from(keep)) {
    const m = byId.get(id);
    if (!m?.ackDeviceId || m.ackN == null) continue;
    const parentId = byDeviceN.get(`${m.ackDeviceId}:${m.ackN}`);
    if (parentId && !keep.has(parentId)) keep.add(parentId);
  }

  return messages.filter(m => keep.has(m.id));
}

// mergeMessages(a, b) — last-write-wins merge by id, THEN a causal splice
// pass on top of the plain (ts, id) baseline order.
//
// ── byId dedup: recency-based, NOT positional ──
// A message id is not always immutable content. Ordinary text/audio/
// image/system messages ARE immutable once sent — a given id's content
// never changes, so which copy "wins" a same-id collision never matters
// for them. Reactions are the deliberate exception: deriveReactionId()
// produces the SAME id for every state a given (sender, target) pair
// ever takes — a real emoji, a manual clear, and the emoji:null
// RECEIVED auto-ack (see protocol.md's Delivery Acknowledgement section)
// all collide on one id by design, so that an emoji change/clear
// naturally replaces rather than duplicates on merge.
//
// The bug this fixes: byId used to be populated by plain array-order
// last-write-wins —
//   for (const m of [...a, ...b]) if (m.id) byId[m.id] = m;
// — "last" meaning last in iteration order, not last in real time. For
// immutable-content ids that's a distinction without a difference. For a
// reaction id it isn't: the auto-ack fires the instant a message
// decrypts+verifies, independent of whatever reaction the user has or
// hasn't picked yet, and can reach a given contact.messages array via a
// different path and a different merge call than the user's actual emoji
// pick (a delayed live delivery, a peer/self backup push, a manual sync
// exchange). If a stale emoji:null object ever ends up LATER in the
// concatenated [...a, ...b] than a genuinely newer emoji pick — entirely
// possible once backups/restores/multi-device are in the mix — the old
// positional rule let it silently overwrite the real reaction with
// nothing. No error, no log line: the reaction just disappears on the
// next render.
//
// Fix: resolve same-id collisions by ts, not position — whichever copy
// actually happened more recently in real time wins, regardless of which
// side of the merge it arrived from or what order the arrays happen to
// be concatenated in. Every reaction (auto-ack or real) stamps a fresh
// Date.now() at send time, so this correctly resolves ack-then-react to
// the emoji, react-then-clear to null, and a stale buffered/backed-up ack
// can no longer regress a fresher local reaction. For immutable-content
// ids this is a no-op (same id always carries the same ts), so it's safe
// to apply unconditionally in this one shared dedup path rather than
// special-casing reactions out. Tiebreak on an exact ts match: the
// incoming (later-iterated) copy wins, same as the old behavior — two
// genuinely different actions landing on the identical millisecond is
// vanishingly unlikely in practice, and the two other unresolved
// dimensions here (mergeMessages has no cross-device vector clock, only
// per-contact ts) mean a perfect tiebreak isn't achievable anyway.
//
// Baseline sort is otherwise unchanged: ts alone isn't a reliable order
// for near-simultaneous messages, so id is added as a stable secondary
// sort key. That baseline is now ALSO the fallback for anything the
// causal pass below can't resolve, and the sibling order used among
// multiple messages that ack the same target — reordering is the
// exception here, not the norm (see Roadmap.md).
//
// Causal pass: a message stamped with ackDeviceId/ackN (see
// getAckPointer, meshchat.js) is understood as "sent after seeing that
// specific (device, n) message" — if that target is present in this
// merged set, splice the message in directly after it, recursively, so
// a reply-to-a-reply nests correctly. Deliberately NOT a full causal/
// vector-clock reorder: multiple messages acking the SAME target keep
// their existing relative (ts, id) order rather than being further
// disambiguated against each other.
function mergeMessages(a, b) {
  const byId = {};
  for (const m of [...(a||[]),...(b||[])]) {
    if (!m.id) continue;
    const existing = byId[m.id];
    // recency wins, not position — see the function-level comment above
    // for why this matters specifically for reaction ids (deriveReactionId
    // deliberately collides across emoji states, including the RECEIVED
    // auto-ack). >= means the incoming copy wins an exact ts tie, matching
    // the old positional behavior for the (effectively never-occurring)
    // case of two genuinely different actions on the identical millisecond.
    if (!existing || (m.ts || 0) >= (existing.ts || 0)) {
      // ackTrusted is sticky across a same-id collision. It marks a
      // message whose ackDeviceId/ackN was established by composing or
      // receiving it LIVE on some device (see sendMessage/receiveMessage,
      // meshchat.js) — never serialized (see serialiseContacts's
      // stripLocalOnly param, and getLast — meshchat.js), so it can never
      // simply arrive over the wire. A later-iterated, untrusted copy of
      // the SAME immutable-content id — e.g. this exact message coming
      // back around via a self-sync/backup/restore merge or an app:sync
      // batch — must not erase a trust fact that already genuinely
      // happened on this device. No-op for reaction ids: they never carry
      // ackDeviceId/ackN/ackTrusted at all, so nothing here changes their
      // existing collide-and-replace behavior.
      const trusted = !!(m.ackTrusted || existing?.ackTrusted);
      byId[m.id] = trusted ? { ...m, ackTrusted: true } : m;
    }
  }

  const baseline = Object.values(byId)
    .sort((x,y) => (x.ts - y.ts) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));

  // Index every (deviceId, n)-bearing message for O(1) ack-pointer
  // resolution instead of scanning the merged set per message. Anything
  // missing either field (reactions, pre-this-feature messages) simply
  // can't be pointed at — it can still be a CHILD via its own ack fields,
  // it just never becomes anyone's parent.
  const byDeviceN = new Map();
  for (const m of baseline) {
    if (m.deviceId && m.n != null) byDeviceN.set(`${m.deviceId}:${m.n}`, m.id);
  }

  // Resolve ack pointers into parent edges. A pointer that resolves to
  // nothing in THIS merged set (target not (yet) present — could still
  // arrive on a later merge) or to the message itself gets no edge and
  // simply stays at its baseline position.
  const parentOf = new Map();   // childId -> targetId
  for (const m of baseline) {
    // Trust gate — a message only participates as a SPLICE CHILD if its
    // ackDeviceId/ackN was established live: composed on this device
    // (sendMessage et al., meshchat.js) or received+verified here
    // (receiveMessage). It is deliberately NOT enough for the field to
    // merely be present — a message arriving via a self-sync/backup/
    // restore merge, or an app:sync batch, never carries ackTrusted at
    // all (see serialiseContacts's stripLocalOnly param and getLast,
    // meshchat.js), so it always fails this check and falls back to its
    // plain (ts, id) baseline position instead of being spliced.
    //
    // This is the fix for the multi-device-switch symptom where a
    // message got inserted mid-history: a stale or foreign device's own
    // causal claim about "what I'd most recently seen" got trusted and
    // used to splice a locally-composed message into the wrong spot.
    // Requiring live provenance closes that without giving up the splice
    // entirely for the case it actually works well — a straight live
    // send/receive exchange between two devices that are actually
    // talking to each other right now.
    //
    // A message failing this gate can still be a valid PARENT target for
    // someone else's trusted pointer — byDeviceN above indexes on
    // deviceId/n, stable content facts, not a claim about ordering — it
    // just never becomes a child itself.
    if (!m.ackDeviceId || m.ackN == null || !m.ackTrusted) continue;
    const targetId = byDeviceN.get(`${m.ackDeviceId}:${m.ackN}`);
    if (targetId && targetId !== m.id) parentOf.set(m.id, targetId);
  }

  // Cycle guard. A real ack graph is always a forest — you can only ack a
  // message that already existed when yours was sent, so nothing should
  // ever point back at its own descendant. This is a pure function over
  // whatever's handed to it, though, and a malformed or replayed set
  // could otherwise send the depth-first emit below into infinite
  // recursion. Walk each parent chain looking for a revisit; break the
  // offending edge (demoting that one message back to its baseline slot)
  // rather than failing the whole merge.
  for (const childId of Array.from(parentOf.keys())) {
    const seen = new Set([childId]);
    let cur = parentOf.get(childId);
    while (cur != null) {
      if (seen.has(cur)) { parentOf.delete(childId); break; }
      seen.add(cur);
      cur = parentOf.get(cur);
    }
  }

  // Group children by target, walked in baseline order — this is what
  // keeps multiple replies to the SAME message in their existing
  // relative (ts, id) order among each other; only a child's position
  // relative to non-siblings changes, never sibling-vs-sibling order.
  const childrenOf = new Map();   // targetId -> [childId, ...] in baseline order
  for (const m of baseline) {
    const targetId = parentOf.get(m.id);
    if (targetId == null) continue;
    if (!childrenOf.has(targetId)) childrenOf.set(targetId, []);
    childrenOf.get(targetId).push(m.id);
  }

  // Emit depth-first: walk baseline order, and for every message that
  // ISN'T itself someone's child (a root), place it, then recursively
  // place its children in their own baseline order, then theirs, etc. A
  // message that IS someone's child is skipped at the top level — it
  // already went out when its parent was placed.
  const out    = [];
  const placed = new Set();
  function place(id) {
    if (placed.has(id)) return;
    placed.add(id);
    out.push(byId[id]);
    for (const childId of childrenOf.get(id) || []) place(childId);
  }
  for (const m of baseline) if (!parentOf.has(m.id)) place(m.id);
  // Belt-and-suspenders: every parent id is guaranteed present in
  // baseline and the graph is guaranteed acyclic after the guard above,
  // so this should be a no-op — but emitting anything somehow still
  // unplaced (in baseline order, at the end) beats silently dropping a
  // message if that invariant is ever wrong.
  for (const m of baseline) place(m.id);

  return out;
}

function mergeContactMeta(local, remote) {
  if ((remote.lastStateChange || 0) > (local.lastStateChange || 0)) {
    local.name            = remote.name;
    local.blocked         = remote.blocked;
    local.lastStateChange = remote.lastStateChange;
  }
  // Backups/restores carry lastRelay too — same timestamp-guarded adoption
  // as updateRelay() already does for relay info embedded in messages.
  // This is what lets a second device pick up a relay change made on a
  // first device, purely through normal backup/restore traffic — no
  // migrate packet involved, since nothing here is a deliberate migration.
  if (remote.lastRelay) updateRelay(local, remote.lastRelay, remote.lastRelaySeen);
}
function esc(str) { return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

function linkify(text) {
  return text.replace(/(https?:\/\/[^\s]+)/g, (url) => {
    try {
      new URL(url);
      // Percent-encode any literal double-quote before it goes into the
      // href attribute — the URL text is untrusted (comes straight from a
      // decrypted message), and a raw " here would close the attribute
      // early and let the rest of the string inject new attributes/markup.
      // %22 round-trips correctly for any genuine URL that happened to
      // contain one, same as any other reserved character.
      const safeHref  = url.replace(/"/g, "%22");
      const short_url = url.length > 50 ? url.slice(0, 47) + "..." : url;
      return `<a href="${safeHref}" target="_blank" rel="noopener noreferrer">${short_url}</a>`;
    } catch { return url; }
  });
}

function relativeDate(ts) {
  const days = Math.floor((Date.now() - ts) / (24 * 60 * 60 * 1000));
  if (days === 0) return "today";
  if (days === 1) return "yesterday";
  if (days < 7)  return `${days}d ago`;
  if (days < 30) return `${Math.floor(days / 7)}w ago`;
  return `${Math.floor(days / 30)}mo ago`;
}