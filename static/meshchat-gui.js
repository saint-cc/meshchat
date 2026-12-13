/* ═════════════════════════════════════════════════════════════
   MESHCHAT — meshchat-gui.js
   All DOM rendering, modals, event wiring, and the in-page log
   console. Depends on lib.js (pure helpers) but not on
   meshchat.js at *load* time — cross-file calls into meshchat.js
   (sendSignal, saveContacts, rebootSignal, transition, etc.) only
   happen inside event-handler closures, which run after every
   script on the page has finished loading, so the forward
   reference is safe.

   Load order: meshchat-lib.js → meshchat-gui.js → meshchat.js → meshchat-identity.js → statemachine.js
═══════════════════════════════════════════════════════════════ */

/* ══════════════════════════════════════════
   LOGGING
   mlog.info()  → console + in-page
   mlog.debug() → console + in-page (shown only while the DEBUG chip is on)
   mlog.warn()  → console.warn + in-page
   mlog.err()   → console.error + in-page
   In-page: docked panel at the bottom of the page (index.html #meshLog). Two ring buffers —
   LOG_MAX_LINES for info/warn/err, LOG_MAX_DEBUG for debug — so debug volume can never push
   real events out. Level and tag filters, copy, follow-scroll; see mlog below.
   Console: hard-cleared every LOG_CLEAR_INTERVAL ms.
═══════════════════════════════════════════════════════════════ */

const LOG_MAX_LINES      = 300;    // info / warn / err
const LOG_MAX_DEBUG      = 300;    // debug — separate ring
const LOG_MAX_TEXT       = 4000;   // per line; text can be contact-controlled
const LOG_CLEAR_INTERVAL = 5 * 60 * 1000;
const MODAL_CLOSE_DELAY_MS    	= 1_200;			// brief pause before closing export/import modal

// message status glyphs — sent: left this device (client-side optimism
// only, no relay round-trip); delivered: the recipient's device decrypted
// AND verified it (via the auto-ack reaction, see receiveMessage in
// meshchat.js); failed: never left the device (no open socket / no relay
// path). Only ever shown on our own ("mine") messages.
const STATUS_GLYPH = { waiting: "⏳", sent: "✔️", delivered: "✔️✔️", failed: "✗" };
const STATUS_TITLE = { waiting: "waiting for a secure session — it sends automatically once one is established",
                       sent: "sent", delivered: "delivered", failed: "failed to send" };

// icon per system-notice kind — keyed by payload.kind, not hardcoded to
// calls. Add an entry here whenever a new system-notice kind is wired up
// (migration confirmation, burn, etc.) rather than inventing a new
// message type each time.
const SYSTEM_ICON = { call: "📞" };

const MAX_DOT_AGE   			= 300_000; 			// = PRUNE_INTERVAL_MS

/* ══════════════════════════════════════════
   THEME — per identity, per device; never synced.
   Colour sets live in style_local.css as :root[data-theme="…"]; "default"
   is simply no data-theme attribute. Picked in EDIT CONTACT on your own
   contact (see contactAction("edit")); applied live on change.

   Two places:
     settings blob .theme       this identity's choice on this device — inside the
                                encrypted settings entry (state.settings, see LOCAL
                                STORAGE in meshchat.js), so only available after login
     meshchat-theme             last theme shown — a plain localStorage key, the ONE
                                readable thing left: the login screen needs it before
                                anyone is known, and it is the fallback for an identity
                                that never picked one
   Login applies the identity's theme (applyTheme at login in the login
   handler) without pinning it: an identity only gets its own entry once its
   owner picks something.
══════════════════════════════════════════ */
const THEME_KEY = "meshchat-theme";   // last shown — plaintext on purpose, see above
const THEMES    = { default: "default (violet)", amber: "amber", matrix: "matrix", solarized: "solarized", dracula: "dracula", monokai: "monokai" };

// `state` is declared in meshchat.js, which loads AFTER this file — at boot it
// doesn't exist yet (typeof is safe on an undeclared name, plain access throws).
function themeIdentity() { return typeof state !== "undefined" ? state.publicId : null; }
// This identity's own pick (settings blob), or null: no identity yet / never picked / not loaded.
function identityTheme() {
  if (!themeIdentity()) return null;
  const t = state.settings && state.settings.theme;
  return Object.hasOwn(THEMES, t) ? t : null;
}

function readTheme(key) {
  try { const t = localStorage.getItem(key); return Object.hasOwn(THEMES, t) ? t : null; }
  catch(e) { return null; }
}

// This identity's theme if it has picked one, else the last one shown, else default.
function loadTheme() {
  const id = themeIdentity();
  return (id && identityTheme()) || readTheme(THEME_KEY) || "default";
}

// remember: write the "last shown" key (login screen).  pin: also record it as
// this identity's own pick in the settings blob (an explicit pick).  Boot passes neither.
function applyTheme(theme, { remember = true, pin = true } = {}) {
  if (!Object.hasOwn(THEMES, theme)) theme = "default";
  if (theme === "default") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.dataset.theme = theme;
  try { if (remember) localStorage.setItem(THEME_KEY, theme); } catch(e) {}
  if (pin && themeIdentity()) setSetting("theme", theme);   // meshchat.js — debounced write of the settings entry
}

applyTheme(loadTheme(), { remember: false, pin: false });   // boot: apply only, no identity yet

const mlog = (() => {
  const RANK      = { debug: 0, info: 1, warn: 2, err: 3 };
  const LEVEL_TAG = { debug: "DEBUG", info: "INFO", warn: "WARN", err: "ERR" };
  const DIRS      = { "→": "out", "←": "in", "●": "on", "○": "off" };

  // Tag → colour family (a CSS class, .f-<family> in style.css). Unlisted tags render in the
  // neutral "other" family, so a new tag needs no change here — add it only to give it a colour.
  const TAG_FAMILY = {};
  for (const [family, tags] of Object.entries({
    crypto : "X4DH KDF AUTH LOGIN KEY CRYPTO",
    net    : "WS RELAY SIGNAL NET ICE RTC MIGRATE",
    msg    : "MSG CALL DATA REACT SYNC HELLO HELD ACK",
    backup : "BACKUP RESTORE EXPORT IMPORT",
    sys    : "STORAGE DEVICE SETTINGS CONTACT BLOCK PUSH SW BOOT",
  })) for (const t of tags.split(" ")) TAG_FAMILY[t] = family;
  const familyOf = (tag) => Object.hasOwn(TAG_FAMILY, tag) ? TAG_FAMILY[tag] : "other";

  const main = [];                 // info / warn / err — capped at LOG_MAX_LINES
  const dbg  = [];                 // debug — own ring, so a burst of debug lines can't push real events out
  const tagsSeen  = new Set();     // first-seen order = chip order
  const mutedTags = new Set();
  let seq = 0;
  let open = false;
  let minRank   = RANK.info;       // level filter: 1 = ALL, 2 = WARN+, 3 = ERR
  let showDebug = false;
  let follow    = true;            // auto-scroll; off while the user has scrolled up to read
  let flushPending = false;        // a rAF flush (scroll + counter) is queued

  const $ = (id) => document.getElementById(id);
  const pad2 = (n) => String(n).padStart(2, "0");
  const fmtTime = (d) => `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  const clip = (s) => s.length > LOG_MAX_TEXT ? s.slice(0, LOG_MAX_TEXT) + "…" : s;

  // First argument of a log call, as text. Nearly always a string already.
  function str(x) {
    if (typeof x === "string") return x;
    if (x instanceof Error) return x.message;
    try { const j = JSON.stringify(x); return j === undefined ? String(x) : j; }
    catch (e) { try { return String(x); } catch (e2) { return "[unprintable]"; } }
  }
  // Debug lines only: primitives after the message, so `mlog.debug("skip", id)` keeps its id in the panel
  // (it used to exist only in the browser console). Objects are not dumped — "{…}" marks that one was passed.
  function extras(a) {
    if (!a.length) return "";
    return " " + a.map(x => x instanceof Error ? x.message
      : (x !== null && (typeof x === "object" || typeof x === "function")) ? "{…}" : String(x)).join(" ");
  }

  /* ── line parsing ──
     The ~100 call sites stay plain strings. At push time each is split into
       [direction glyph] [UPPERCASE TAG] body
     e.g. "SETTINGS   own relay cleared", "→ MSG sent id=ab12", "X4DH → propose". Anything that does not
     fit (no tag, no glyph) is just a body. */
  const LINE_RE = /^\s*([→←●○])?\s*(?:([A-Z][A-Z0-9_]{1,14})(?=[\s:→←●○]|$)[:\s]*)?([\s\S]*)$/;
  function parse(raw) {
    const m = LINE_RE.exec(raw);
    let dir = m[1] || "", tag = m[2] || "", body = m[3];
    if (!dir) {
      const d = /^([→←●○])\s*/.exec(body);
      if (d) { dir = d[1]; body = body.slice(d[0].length); }
    }
    return { dir, tag, body };
  }

  /* ── rendering ──
     DOM nodes + textContent, never innerHTML. Log lines are built from strings a contact or a relay
     controls (a system-message kind/text, a reaction emoji, a migrate's new relay address, a relay's
     version/reason field, …), and this code runs even while the panel is hidden — so interpolating
     them into markup meant any contact could run script in the page that holds state.keys and the
     remembered-login secret. textContent makes "is this string escaped?" a question that can no
     longer be answered wrongly by a future log call. Every className below is a fixed literal or a
     lookup into a fixed table (level, family, direction) — never log text. */
  const mk = (tagName, cls, text) => {
    const n = document.createElement(tagName);
    n.className = cls;
    if (text) n.textContent = text;
    return n;
  };

  // ✓ ✗ tinted green / red, key=value split into dim key + bright value; everything else plain text.
  const TOKEN_RE = /([✓✔]️?)|([✗✘]️?)|\b([A-Za-z_][\w.]*)=(\S*)/g;
  function fillBody(el, text) {
    let last = 0, m;
    TOKEN_RE.lastIndex = 0;
    while ((m = TOKEN_RE.exec(text))) {
      if (m.index > last) el.appendChild(document.createTextNode(text.slice(last, m.index)));
      if (m[1])      el.appendChild(mk("span", "mlog-ok",  m[1]));
      else if (m[2]) el.appendChild(mk("span", "mlog-bad", m[2]));
      else {
        el.appendChild(mk("span", "mlog-k", m[3] + "="));
        if (m[4]) el.appendChild(mk("span", "mlog-v", m[4]));
      }
      last = TOKEN_RE.lastIndex;
    }
    if (last < text.length) el.appendChild(document.createTextNode(text.slice(last)));
  }

  // time | level dot | tag chip | direction | text
  function buildRow(e) {
    const row = mk("div", "mlog-row " + e.level);
    if (e.tag) row.dataset.tag = e.tag;          // hook for themes: [data-tag="MSG"] (tag is [A-Z0-9_] only, from the parser)
    const t = mk("span", "mlog-t", e.time);
    t.title = `${e.time}.${String(e.ms).padStart(3, "0")}`;
    row.appendChild(t);
    row.appendChild(mk("span", "mlog-dot"));
    row.appendChild(e.tag ? mk("span", "mlog-tag f-" + familyOf(e.tag), e.tag) : mk("span", "mlog-notag"));
    row.appendChild(mk("span", "mlog-dir" + (e.dir ? " d-" + DIRS[e.dir] : ""), e.dir));
    const txt = mk("span", "mlog-txt");
    fillBody(txt, e.body);
    row.appendChild(txt);
    return row;
  }

  function matches(e) {
    if (e.tag && mutedTags.has(e.tag)) return false;
    if (e.level === "debug") return showDebug && minRank <= RANK.info;   // debug ranks below ALL, so only ALL can include it
    return RANK[e.level] >= minRank;
  }
  const visibleEntries = () => main.concat(dbg).filter(matches).sort((a, b) => a.seq - b.seq);

  const nearBottom = (body) => body.scrollHeight - body.scrollTop - body.clientHeight < 6;

  function updateFollowBtn() {
    const b = $("meshLogFollow");
    if (b) b.classList.toggle("on", follow);
  }
  function updateCount() {
    const c = $("meshLogCount"), body = $("meshLogBody");
    if (!c || !body) return;
    c.textContent = `${body.childElementCount} / ${main.length + dbg.length}`;
  }

  // One rAF per burst of pushes: scroll once, update the counter once. scrollPending-style guard: while a
  // flush is queued, scroll events (our own appends/trims shifting the content) must not flip `follow` off.
  function scheduleFlush() {
    if (flushPending) return;
    flushPending = true;
    requestAnimationFrame(() => {
      flushPending = false;
      const body = $("meshLogBody");
      if (!open || !body) return;
      if (follow) body.scrollTop = body.scrollHeight;
      updateCount();
    });
  }

  function render() {
    const body = $("meshLogBody");
    if (!open || !body) return;
    for (const e of main) e.el = null;
    for (const e of dbg)  e.el = null;
    const frag = document.createDocumentFragment();
    for (const e of visibleEntries()) { e.el = buildRow(e); frag.appendChild(e.el); }
    body.textContent = "";
    body.appendChild(frag);
    updateCount();
    if (follow) body.scrollTop = body.scrollHeight;
  }

  /* ── tag chips (filter bar) ── */
  function makeTagChip(tag) {
    const b = mk("button", "mlog-tag mlog-tagchip f-" + familyOf(tag) + (mutedTags.has(tag) ? " off" : ""), tag);
    b.type = "button";
    b.title = "hide / show " + tag + " lines";
    b.addEventListener("click", () => {
      if (mutedTags.has(tag)) mutedTags.delete(tag); else mutedTags.add(tag);
      b.classList.toggle("off", mutedTags.has(tag));
      updateTagsAllBtn();
      render();
    });
    return b;
  }
  function renderTags() {
    const box = $("meshLogTags");
    if (!box) return;
    box.textContent = "";
    for (const tag of tagsSeen) box.appendChild(makeTagChip(tag));
    updateTagsAllBtn();
  }
  function updateTagsAllBtn() {
    const b = $("meshLogTagsAll");
    if (b) b.classList.toggle("on", mutedTags.size === 0);
  }

  /* ── buffer ── */
  function push(level, raw) {
    raw = clip(raw);
    const d = new Date();
    const { dir, tag, body } = parse(raw);
    const e = { seq: seq++, time: fmtTime(d), ms: d.getMilliseconds(), level, raw, dir, tag, body, el: null };
    const ring = level === "debug" ? dbg : main;
    const cap  = level === "debug" ? LOG_MAX_DEBUG : LOG_MAX_LINES;
    ring.push(e);
    if (ring.length > cap) {
      const old = ring.shift();
      if (old.el) { old.el.remove(); old.el = null; }
    }
    if (tag && !tagsSeen.has(tag)) {
      tagsSeen.add(tag);
      if (open) { const box = $("meshLogTags"); if (box) box.appendChild(makeTagChip(tag)); }
    }
    if (!open) return;
    const bodyEl = $("meshLogBody");
    if (bodyEl && matches(e)) { e.el = buildRow(e); bodyEl.appendChild(e.el); }
    scheduleFlush();
  }

  /* ── controls — wired here (not in meshchat-boot.js) so the panel is self-contained;
        the ids that boot.js already wires (#meshLogClear, #meshLogHide) are unchanged ── */
  const on = (id, ev, fn) => { const el = $(id); if (el) el.addEventListener(ev, fn); };

  function copyAll() {
    const text = visibleEntries().map(e => `${e.time} ${LEVEL_TAG[e.level].padEnd(5)} ${e.raw}`).join("\n");
    const btn = $("meshLogCopy");
    const flash = (msg) => {
      if (!btn) return;
      btn.textContent = msg;
      setTimeout(() => { btn.textContent = "COPY"; }, 1200);
    };
    const fallback = () => {          // no async clipboard (insecure context, old browser)
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e) {}
      ta.remove();
      flash(ok ? "COPIED" : "FAILED");
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => flash("COPIED"), fallback);
    } else fallback();
  }

  const levels = $("meshLogLevels");
  if (levels) for (const b of levels.children) b.addEventListener("click", () => {
    minRank = Number(b.dataset.level);
    for (const o of levels.children) o.classList.toggle("on", o === b);
    const dbtn = $("meshLogDebug");
    if (dbtn) dbtn.classList.toggle("blocked", minRank > RANK.info);   // debug can only show under ALL
    render();
  });
  on("meshLogDebug", "click", (ev) => {
    showDebug = !showDebug;
    ev.currentTarget.classList.toggle("on", showDebug);
    render();
  });
  on("meshLogTagsAll", "click", () => {
    mutedTags.clear();
    renderTags();
    render();
  });
  on("meshLogFollow", "click", () => {
    follow = true;
    updateFollowBtn();
    const body = $("meshLogBody");
    if (body) body.scrollTop = body.scrollHeight;
  });
  on("meshLogCopy", "click", copyAll);
  on("meshLogBody", "scroll", (ev) => {
    if (flushPending) return;         // our own append / trim moved the content, not the user
    follow = nearBottom(ev.currentTarget);
    updateFollowBtn();
  });

  return {
    debug : (text, ...a) => { console.debug("[MC]", text, ...a); push("debug", str(text) + extras(a)); },
    info  : (text, ...a) => { console.log  ("[MC]", text, ...a); push("info",  str(text)); },
    warn  : (text, ...a) => { console.warn ("[MC]", text, ...a); push("warn",  str(text)); },
    err   : (text, ...a) => { console.error("[MC]", text, ...a); push("err",   str(text)); },
    clear : ()           => { main.length = 0; dbg.length = 0; tagsSeen.clear(); renderTags(); render(); },
    show  : ()           => {
      open = true; follow = true;
      const el = $("meshLog");
      if (el) el.classList.add("open");
      updateFollowBtn();
      renderTags();
      render();
    },
    hide  : ()           => {
      open = false;
      const el = $("meshLog");
      if (el) el.classList.remove("open");
      const body = $("meshLogBody");
      if (body) body.textContent = "";         // rows are rebuilt on show; nothing is kept in the DOM while closed
      for (const e of main) e.el = null;
      for (const e of dbg)  e.el = null;
    },
    toggle: ()           => open ? mlog.hide() : mlog.show(),
  };
})();

setInterval(() => {
  console.clear();
  console.log("[MC] console cleared", new Date().toLocaleTimeString());
}, LOG_CLEAR_INTERVAL);

/* ══════════════════════════════════════════
   LOGIN NOTICES
══════════════════════════════════════════ */
function setRandomLoginNotice() {
const notices = [
  "<strong>note —</strong> your name and passphrase are your identity.<br>there are no accounts to recover.",
  "<strong>hint —</strong> your passphrase is the only way to your identity.<br>choose it carefully.",
  "<strong>hint —</strong> contacts are stored on your device.<br>your network grows one friend at a time.",
  "<strong>hint —</strong> relay servers forward encrypted messages.<br>they cannot read what they carry.",
  "<strong>hint —</strong> your current relay is shared automatically with contacts.<br>moving later is supported.",
  "<strong>hint —</strong> conversations may update over time.<br>late messages are placed where they belong.",
  "<strong>hint —</strong> different devices may briefly disagree.<br>they converge as information spreads.",
  "<strong>hint —</strong> the last activity shown is the last one observed.<br>absence is not proof of absence.",
  "<strong>hint —</strong> relay servers are temporary meeting places.<br>your identity is independent of any relay.",
  "<strong>hint —</strong> encrypted peer backups help devices catch up.<br>no central history exists.",
  "<strong>hint —</strong> resilience comes before immediacy.<br>the network prefers eventual delivery over failure.",
  "<strong>hint —</strong> your contacts maintain their own view of the network.<br>there is no global directory.",
  "<strong>hint —</strong> trust people, not servers.<br>servers transport data, they do not define identity.",
  "<strong>hint —</strong> every message can carry updated relay information.<br>the network repairs itself through conversation.",
  "<strong>hint —</strong> if something seems missing, don't panic.<br>distributed systems occasionally take the scenic route."
];
  const el = document.getElementById("loginNotice");
  if (el) el.innerHTML = notices[Math.floor(Math.random() * notices.length)];
}

['inputName', 'inputPassphrase'].forEach(id => {
    document.getElementById(id).addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            document.getElementById('loginButton').click();
        }
    });
});

/* ══════════════════════════════════════════
   FADING GREEN DOT
══════════════════════════════════════════ */
const dotTimestamps = {};
const DOT_ON_COLOR  = [17, 255, 17];
const DOT_OFF_COLOR = [17,  17, 17];

// Called from meshchat.js's markOnline()/pruneOnline() — presence tracking
// lives in meshchat.js, but the fading-dot render state is gui.js's own.
function touchDot(id) { dotTimestamps[id] = Date.now(); }
function clearDot(id) { dotTimestamps[id] = null; }

function dotColor(id) {
  const ts = dotTimestamps[id];
  if (!ts) return `rgb(${DOT_OFF_COLOR.join(",")})`;
  const t = Math.min(1, (Date.now() - ts) / MAX_DOT_AGE);
  return `rgb(${Math.round(lerp(DOT_ON_COLOR[0],DOT_OFF_COLOR[0],t))},${Math.round(lerp(DOT_ON_COLOR[1],DOT_OFF_COLOR[1],t))},${Math.round(lerp(DOT_ON_COLOR[2],DOT_OFF_COLOR[2],t))})`;
}

function tickDots() {
  document.querySelectorAll(".contactStatus[data-dot-id]").forEach(el => {
    el.style.background = dotColor(el.dataset.dotId);
  });
  requestAnimationFrame(tickDots);
}
requestAnimationFrame(tickDots);
function setSyncStatus(msg) { document.getElementById("syncStatus").textContent = msg; }

// Build the reaction row rendered below a message bubble.
// Shows both sides' emojis + ↩ trigger if no own reaction yet.
function buildReactionRow(msgId, allMsgs, mine) {
  const reactions     = allMsgs.filter(m => m.type === "reaction" && m.targetId === msgId);
  const myReaction    = reactions.find(r => r.from === state.publicId);
  const theirReaction = reactions.find(r => r.from !== state.publicId);

  const row = document.createElement("div");
  row.className  = "reaction-row";
  // absolutely pinned to bottom-right inside the bubble
  row.style.cssText = "position:absolute;bottom:4px;right:6px;display:flex;align-items:center;gap:3px;";

  // Their emoji (read-only label)
  if (theirReaction?.emoji) {
    const span = document.createElement("span");
    span.className   = "reaction-emoji theirs-emoji";
    span.title       = "their reaction";
    span.textContent = theirReaction.emoji === ":)" ? "😊" : "😞";
    row.appendChild(span);
  }

  // My emoji (clickable to change/clear) or ↩ trigger — suppressed on own bubbles
  if (myReaction?.emoji) {
    const btn = document.createElement("button");
    btn.className   = "reaction-emoji mine-emoji";
    btn.title       = "click to change or clear";
    btn.textContent = myReaction.emoji === ":)" ? "😊" : "😞";
    btn.onclick = (e) => { e.stopPropagation(); showReactionPicker(btn, msgId, myReaction.emoji); };
    row.appendChild(btn);
  } else if (!mine) {
    const trigger = document.createElement("button");
    trigger.className   = "reaction-trigger-btn";
    trigger.title       = "react";
    trigger.textContent = "↩";
    trigger.onclick = (e) => { e.stopPropagation(); showReactionPicker(trigger, msgId, null); };
    row.appendChild(trigger);
  }

  return row;
}

// Small inline picker that opens next to the anchor element.
let _openPicker = null;

function showReactionPicker(anchor, msgId, current) {
  if (_openPicker) { _openPicker.remove(); _openPicker = null; }

  const picker = document.createElement("div");
  picker.className = "reaction-picker-popup";
  _openPicker = picker;

  const opts = [
    { label: "😊", value: ":)"  },
    { label: "😞", value: ":("  },
    { label: "✕",  value: null  },
  ];

  opts.forEach(({ label, value }) => {
    if (value === current) return;  // skip already-active choice
    const btn = document.createElement("button");
    btn.textContent = label;
    btn.title       = value === null ? "clear reaction" : value;
    btn.onclick = async (e) => {
      e.stopPropagation();
      picker.remove(); _openPicker = null;
      await sendReaction(msgId, value);
    };
    picker.appendChild(btn);
  });

  anchor.parentNode.insertBefore(picker, anchor.nextSibling);

  // close picker on any outside click
  setTimeout(() => {
    document.addEventListener("click", function _close() {
      if (_openPicker) { _openPicker.remove(); _openPicker = null; }
      document.removeEventListener("click", _close);
    }, { once: true });
  }, 0);
}

/* ══════════════════════════════════════════
   CALL UI — incoming banner, header buttons, video overlay
   statemachine.js's onStateEnter calls these on phase entry; media itself
   lives in meshchat.js (getCallView is the one read the overlay needs, and
   setCameraEnabled / setMicEnabled the only writes).
══════════════════════════════════════════ */
let incomingCallContactId = null;

function showIncomingCallUI(id) {
  incomingCallContactId = id;
  const contact = state.contacts[id];
  const video   = contact?.call?.media === "video";
  document.getElementById("incomingCallName").textContent =
    (contact?.name || pid(id)) + (video ? " is video calling…" : " is calling…");
  // A video invite has two ways to answer; a voice invite just one.
  document.getElementById("answerCallBtn").textContent = video ? "ANSWER WITH VIDEO" : "ANSWER";
  document.getElementById("answerCallAudioBtn").hidden = !video;
  document.getElementById("incomingCallBanner").classList.add("open");
  updateCallHeaderBtn(id);
}

function hideIncomingCallUI(id) {
  if (incomingCallContactId === id) {
    incomingCallContactId = null;
    document.getElementById("incomingCallBanner").classList.remove("open");
  }
  updateCallHeaderBtn(id);
}

// Reflects call.phase on the header buttons — only touches the DOM if the
// contact in question is the one currently open, same guard pattern as
// updateChatRelayInfo.
function updateCallHeaderBtn(id) {
  if (id !== state.currentChat) return;
  refreshChatInfo(id);   // phase changed — keep the info panel in step
  const btn = document.getElementById("callBtn");
  if (!btn) return;
  const isMe    = id === state.publicId;
  const phase  = state.contacts[id]?.call?.phase || "idle";
  const GLYPH  = { idle: "☎", calling: "☎…", ringing: "☎…", negotiating: "☎…", connected: "⏹", failed: "☎" };
  const TITLE  = { idle: "Call", calling: "Calling… (click to cancel)", ringing: "Incoming — use the popup",
                   negotiating: "Connecting… (click to cancel)", connected: "Hang up", failed: "Call failed (click to reset)" };
  btn.className   = "state-" + phase;
  btn.classList.toggle("visible", !isMe);
  btn.textContent = GLYPH[phase]  || "☎";
  btn.title       = TITLE[phase]  || "Call";
  btn.disabled    = phase === "ringing";   // answer/decline only via the popup, to avoid two conflicting controls

  // The video button only STARTS a video call; once any call is up, the
  // one call button above is the cancel / hang-up control for both kinds.
  const vbtn = document.getElementById("videoBtn");
  if (vbtn) {
    vbtn.classList.toggle("visible", !isMe);
    vbtn.disabled = phase !== "idle";
    vbtn.title    = phase === "idle" ? "Video call" : "Use the call button to cancel / hang up";
  }
}

document.getElementById("callBtn").onclick = () => {
  const id = state.currentChat;
  if (!id || id === state.publicId) return;
  const phase = state.contacts[id]?.call?.phase || "idle";
  if (phase === "idle")                              startCall(id);
  else if (phase === "calling" || phase === "negotiating") cancelCall(id);
  else if (phase === "connected")                    endCall(id);
  else if (phase === "failed")                       transition(id, { type: "reset" });
};

document.getElementById("videoBtn").onclick = () => {
  const id = state.currentChat;
  if (!id || id === state.publicId) return;
  if ((state.contacts[id]?.call?.phase || "idle") === "idle") startCall(id, true);
};

document.getElementById("answerCallBtn").onclick      = () => { if (incomingCallContactId) answerCall(incomingCallContactId, true); };   // answerCall ignores "true" on a voice invite
document.getElementById("answerCallAudioBtn").onclick = () => { if (incomingCallContactId) answerCall(incomingCallContactId, false); };
document.getElementById("declineCallBtn").onclick     = () => { if (incomingCallContactId) cancelCall(incomingCallContactId); };

/* ── video overlay ──
   Shown for a VIDEO call while it is negotiating or connected, hidden
   otherwise; a voice call never opens it. Called on every phase entry and
   whenever the media layer changes something (camera toggled, remote
   track muted/unmuted, video declined). Idempotent: it only touches
   srcObject when the stream actually changed, so repeated updates don't
   restart playback. */
let callOverlayContactId = null;
let _wakeLock = null;

async function holdScreenAwake(on) {
  try {
    if (on && !_wakeLock && navigator.wakeLock) {
      _wakeLock = await navigator.wakeLock.request("screen");
      _wakeLock.addEventListener("release", () => { _wakeLock = null; });
    } else if (!on && _wakeLock) {
      await _wakeLock.release();
      _wakeLock = null;
    }
  } catch(e) { /* best-effort — a denied/unsupported wake lock is not an error */ }
}
// The browser drops a wake lock when the tab is hidden; take it back on return.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && callOverlayContactId) holdScreenAwake(true);
});

function setVideoSrc(el, stream) {
  if (el.srcObject === stream) return;
  el.srcObject = stream || null;
  if (stream) el.play?.().catch(() => {});   // iOS/Safari sometimes needs the nudge despite autoplay
}

function updateCallOverlay(id) {
  const ov = document.getElementById("callOverlay");
  if (!ov) return;
  const phase = state.contacts[id]?.call?.phase || "idle";
  const view  = getCallView(id);
  const show  = view.video && (phase === "negotiating" || phase === "connected");

  if (!show) {
    if (callOverlayContactId !== id) return;   // some other contact's call owns the overlay
    callOverlayContactId = null;
    ov.classList.remove("open", "remote-off", "local-on");
    setVideoSrc(document.getElementById("callRemoteVideo"), null);
    setVideoSrc(document.getElementById("callLocalVideo"),  null);
    holdScreenAwake(false);
    return;
  }

  if (callOverlayContactId !== id) {
    callOverlayContactId = id;
    holdScreenAwake(true);
  }
  ov.classList.add("open");
  document.getElementById("callOverlayName").textContent = state.contacts[id]?.name || pid(id);
  setVideoSrc(document.getElementById("callRemoteVideo"), view.remoteVideo);
  setVideoSrc(document.getElementById("callLocalVideo"),  view.localVideo);
  ov.classList.toggle("remote-off", !view.remoteLive);
  ov.classList.toggle("local-on",   !!view.localVideo);
  // Before connect there is nothing to show yet; after, no frames = their camera is off.
  document.getElementById("callRemoteOff").textContent = phase === "connected" ? "camera off" : "connecting…";

  const mic = document.getElementById("callMicBtn");
  mic.textContent = view.micOn ? "MIC ON" : "MIC OFF";
  mic.classList.toggle("off", !view.micOn);
  const cam = document.getElementById("callCamBtn");
  cam.textContent = view.camOn ? "CAMERA ON" : "CAMERA OFF";
  cam.classList.toggle("off", !view.camOn);
  cam.disabled = !view.camCanToggle;   // no camera / audio-only answer: nothing to toggle
  cam.title    = view.camCanToggle ? "" : "No outgoing video on this call";
}

document.getElementById("callMicBtn").onclick = () => {
  const id = callOverlayContactId;
  if (id) setMicEnabled(id, !getCallView(id).micOn);
};
document.getElementById("callCamBtn").onclick = () => {
  const id = callOverlayContactId;
  if (id) setCameraEnabled(id, !getCallView(id).camOn);
};
document.getElementById("callHangupBtn").onclick = () => {
  const id = callOverlayContactId;
  if (!id) return;
  const phase = state.contacts[id]?.call?.phase;
  if (phase === "connected") endCall(id);
  else if (phase === "negotiating") cancelCall(id);
};

// Call notices carry the caller's network ID, not a name (see
// sendCallNotice in meshchat.js); we show OUR name for that contact instead.
// Exact-match on purpose, and only when the ID IS the message's sender —
// otherwise a contact could put someone else's ID in the text and have it
// shown under that person's name. Anything that doesn't match (older notices
// that carry a login name, other system texts) is shown verbatim.
const CALL_NOTICE_RE = /^(\S+) is attempting a (WebRTC(?: video)? connection)$/;
function systemMsgText(m) {
  const t = m.text || "";
  if (m.kind === "call") {
    const r = CALL_NOTICE_RE.exec(t);
    if (r && r[1] === m.from) {
      const who = m.from === state.publicId ? "You are" : (state.contacts[m.from]?.name || pid(m.from)) + " is";
      return `${who} attempting a ${r[2]}`;
    }
  }
  return t;
}

/* ══════════════════════════════════════════
   DATA-CHANNEL TEST — header button, accept banner, result toast
   Same shape as the call UI above (that is deliberate — the session
   machinery underneath is the same table), minus anything media. The
   result toast is where the one thing this feature produces ends up:
   "it works (N ms)" or "it doesn't". It is transient and never written
   into contact.messages — a connection test isn't conversation, and
   anything in messages is backed up and synced to sibling devices.
══════════════════════════════════════════ */
let incomingDataContactId = null;

function showIncomingDataUI(id) {
  incomingDataContactId = id;
  const contact = state.contacts[id];
  document.getElementById("incomingDataName").textContent = (contact?.name || pid(id)) + " wants to test the data channel";
  document.getElementById("incomingDataBanner").classList.add("open");
  updateDataHeaderBtn(id);
}

function hideIncomingDataUI(id) {
  if (incomingDataContactId === id) {
    incomingDataContactId = null;
    document.getElementById("incomingDataBanner").classList.remove("open");
  }
  updateDataHeaderBtn(id);
}

// Reflects data.phase on the header button — same only-if-open guard as
// updateCallHeaderBtn.
function updateDataHeaderBtn(id) {
  if (id !== state.currentChat) return;
  refreshChatInfo(id);   // phase changed — keep the info panel in step
  const btn = document.getElementById("dataBtn");
  if (!btn) return;
  const isMe  = id === state.publicId;
  const phase = state.contacts[id]?.data?.phase || "idle";
  const GLYPH = { idle: "⇄", calling: "⇄…", ringing: "⇄…", negotiating: "⇄…", connected: "⇄…", failed: "⇄" };
  const TITLE = { idle: "Test data channel", calling: "Waiting for answer… (click to cancel)", ringing: "Incoming — use the popup",
                  negotiating: "Connecting… (click to cancel)", connected: "Testing… (click to end)", failed: "Test failed (click to reset)" };
  btn.className   = "state-" + phase;
  btn.classList.toggle("visible", !isMe);
  btn.textContent = GLYPH[phase] || "⇄";
  btn.title       = TITLE[phase] || "Test data channel";
  btn.disabled    = phase === "ringing";   // accept/decline only via the popup, to avoid two conflicting controls
}

document.getElementById("dataBtn").onclick = () => {
  const id = state.currentChat;
  if (!id || id === state.publicId) return;
  const phase = state.contacts[id]?.data?.phase || "idle";
  if (phase === "idle")                                                   startData(id);
  else if (phase === "calling" || phase === "negotiating")                cancelData(id);
  else if (phase === "connected")                                         endData(id);
  else if (phase === "failed")                                            transition(id, { type: "reset" }, "data");
};

document.getElementById("answerDataBtn").onclick  = () => { if (incomingDataContactId) answerData(incomingDataContactId); };
document.getElementById("declineDataBtn").onclick = () => { if (incomingDataContactId) cancelData(incomingDataContactId); };

// textContent, never innerHTML — the text carries a contact's local display
// name, and nothing here should ever be a way to turn that into markup.
let _dataToastTimer = null;
function showDataToast(text, ok) {
  const el = document.getElementById("dataToast");
  el.textContent = (ok ? "✓ " : "✗ ") + text;
  el.className   = "open " + (ok ? "ok" : "fail");
  clearTimeout(_dataToastTimer);
  _dataToastTimer = setTimeout(() => { el.className = ""; }, 7000);
}

/* ══════════════════════════════════════════
   QR
══════════════════════════════════════════ */
let scanner = null, scannerRunning = false;

// live: the address~token string is ~25 chars longer than a plain address, and at
// qrcodejs's default error-correction level (H) that pushes it to a denser version
// whose modules are too small to scan off a PC screen. A screen can't be scuffed
// the way paper can, so live QRs use level M and a bigger canvas instead.
function buildMyQR(key, live = false) {
  const el = document.getElementById("myQrCode");
  el.innerHTML = "";
  if (!key) return;
  const size = live ? 240 : 192;
  const opts = { text: key, width: size, height: size, colorDark: "#000", colorLight: "#fff" };
  if (live && window.QRCode?.CorrectLevel) opts.correctLevel = QRCode.CorrectLevel.M;
  try { new QRCode(el, opts); }
  catch(e) { el.textContent = "QR unavailable"; }
}

/* ── LIVE (ONE-WAY) QR — show side ──
   Protocol (token, arming, introduction) lives in meshchat.js; this is only
   the dialog. OFFLINE mode is the plain address QR, unchanged. LIVE mode arms
   a single-use token for QR_TOKEN_TTL_MS and shows <address>~<token>. It is
   never re-armed on its own: an expired QR stays expired until NEW QR is
   pressed, so a QR can't sit live on an unattended screen. Closing the dialog
   or switching mode disarms at once. Nothing here is remembered across opens. */
let qrMode = "offline", _qrLiveTick = null, _qrLiveRenderedFor = null;

function qrLiveStopTick() { clearInterval(_qrLiveTick); _qrLiveTick = null; }

function fmtCountdown(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
}

function qrLiveSetStatus(text, cls) {
  const el = document.getElementById("qrLiveStatus");
  el.textContent = text;
  el.className   = cls || "";
}

// With no live token there is nothing to show or copy — hide the box rather than leave a blank QR frame.
function qrShowBox(on) { document.getElementById("myKeyBox").style.display = on ? "" : "none"; }

function setQrMode(mode) {
  qrMode = mode === "live" ? "live" : "offline";
  document.getElementById("qrModeOffline").classList.toggle("active", qrMode === "offline");
  document.getElementById("qrModeLive").classList.toggle("active",    qrMode === "live");
  renderQrShow();
}

function renderQrShow() {
  const info = document.getElementById("qrLiveInfo"), hint = document.getElementById("qrShowHint");
  document.getElementById("qrLiveClaimed").style.display = "none";
  qrLiveStopTick();
  if (qrMode !== "live") {
    disarmQrLive("mode switched", { notify: false });
    info.style.display = "none";
    qrShowBox(true);
    document.getElementById("myKeyDisplay").textContent = state.shareableKey;
    buildMyQR(state.shareableKey);
    hint.textContent = "let your contact scan this · or copy key above";
    return;
  }
  info.style.display = "";
  hint.textContent = "they scan this and are added on your side automatically · works once, for 2 minutes, while you stay online";
  refreshQrLive();
}

function refreshQrLive() {
  document.getElementById("qrLiveClaimed").style.display = "none";
  qrLiveStopTick();
  const btn = document.getElementById("qrLiveRefresh");
  if (state.ws?.readyState !== WebSocket.OPEN) {
    disarmQrLive("not connected", { notify: false });
    document.getElementById("myQrCode").innerHTML = "";
    document.getElementById("myKeyDisplay").textContent = "—";
    qrShowBox(false);
    qrLiveSetStatus("not connected to your relay — live mode needs you online", "warn");
    btn.style.display = "";
    return;
  }
  const armed = armQrLive();
  if (!armed) { qrLiveSetStatus("couldn't create a live QR", "warn"); btn.style.display = ""; return; }
  qrShowBox(true);
  document.getElementById("myKeyDisplay").textContent = armed.text;
  buildMyQR(armed.text, true);
  btn.style.display = "none";
  const tick = () => qrLiveSetStatus("live · valid for " + fmtCountdown(armed.expiresAt - Date.now()) + " · single use", "ok");
  tick();
  _qrLiveTick = setInterval(tick, 500);
}

// Called by meshchat.js when the armed token ends for a reason the dialog
// didn't cause itself: it expired, or somebody claimed it.
function onQrLiveEnded(reason, claimedId) {
  qrLiveStopTick();
  if (qrMode !== "live" || !document.getElementById("modalOverlay").classList.contains("open")) return;
  document.getElementById("myQrCode").innerHTML = "";
  document.getElementById("myKeyDisplay").textContent = "—";
  qrShowBox(false);
  const btn = document.getElementById("qrLiveRefresh");
  btn.style.display = "";
  if (reason === "claimed" && claimedId) {
    qrLiveSetStatus("✓ added " + claimedId.slice(0, 8) + "… — QR closed. The person who scanned can check this id against their own.", "ok");
    const box = document.getElementById("qrLiveClaimed"), input = document.getElementById("qrLiveName");
    input.value = "";
    box.style.display = "";
    document.getElementById("qrLiveNameSave").onclick = async () => {
      const val = input.value.trim(), c = state.contacts[claimedId];
      if (!val || !c) return;
      c.name = val; c.lastStateChange = Date.now();
      await saveContacts();
      renderContactList();
      if (state.currentChat === claimedId) document.getElementById("chatHeaderName").textContent = val;
      qrLiveSetStatus("✓ saved as " + val, "ok");
      box.style.display = "none";
    };
  } else {
    qrLiveSetStatus("QR expired", "warn");
  }
}

function switchTab(tab) {
  if (tab !== "scan" && scannerRunning) stopScanner();
  ["show","scan","paste"].forEach(t => {
    const T = t.charAt(0).toUpperCase() + t.slice(1);
    document.getElementById("tab"   + T)?.classList.toggle("active", t === tab);
    document.getElementById("panel" + T)?.classList.toggle("active", t === tab);
  });
}

async function toggleScanner() { scannerRunning ? stopScanner() : await startScanner(); }

async function startScanner() {
  const btn = document.getElementById("scanToggleBtn");
  btn.textContent = "STOP CAMERA";
  btn.classList.add("active");
  document.getElementById("scanResult").textContent = "";
  scanner = new Html5Qrcode("qrReader");
  try {
    await scanner.start(
      { facingMode: "environment" },
      { fps: 10, qrbox: 200 },
      (decoded) => {
        document.getElementById("scanResult").textContent = "✓ key captured";
        document.getElementById("modalContactKey").value  = decoded.trim();
        updateKeyHint();
        stopScanner();
        switchTab("paste");
        document.getElementById("modalContactName").focus();
      },
      () => {}
    );
    scannerRunning = true;
  } catch(e) {
    btn.textContent = "START CAMERA";
    btn.classList.remove("active");
    document.getElementById("scanResult").textContent = "camera error: " + e.message;
    scannerRunning = false;
  }
}

function stopScanner() {
  if (!scanner || !scannerRunning) return;
  scanner.stop().then(() => {
    document.getElementById("qrReader").innerHTML = "";
    scannerRunning = false;
    const btn = document.getElementById("scanToggleBtn");
    btn.textContent = "START CAMERA";
    btn.classList.remove("active");
  }).catch(() => {});
}

/* ══════════════════════════════════════════
   UI
══════════════════════════════════════════ */
function setConnected(on) {
  document.getElementById("connDot").className       = on ? "connected" : "";
  document.getElementById("connLabel").textContent   = on ? "connected · " + state.publicId.slice(0,8) + "…" : "disconnected";
  document.getElementById("sidebarMeta").textContent = on ? state.user + " · " + state.publicId.slice(0,8) + "…" : "not connected";
}


let showBlocked = false;

function toggleShowBlocked() {
  showBlocked = !showBlocked;
  renderContactList();
}

// X4DH.md — per-device status dot, reused verbatim for both contact rows
// and the self row (state.x4dhSessions is keyed by contactId including
// state.publicId itself, no special-casing needed). Threshold mirrors
// checkStuckX4DHSessions (meshchat.js) exactly — same constant, so the
// popover and the in-page stuck-session warning can never silently
// disagree about what counts as "stuck."
function x4dhDotInfo(contactId, deviceId) {
  const session = state.x4dhSessions[contactId]?.[deviceId];
  if (!session) return { color: "var(--muted)", title: "X4DH: no session yet" };
  if (session.stage === "rk1") return { color: "var(--online)", title: "X4DH: upgraded (RK1 · post-quantum hybrid)" };
  const stuck = (Date.now() - (session.establishedAt || 0)) > X4DH_STUCK_RK0_THRESHOLD_MS;
  return stuck
    ? { color: "var(--danger)", title: "X4DH: stuck at RK0" }
    : { color: "var(--accent)", title: "X4DH: RK0, handshake in progress" };
}

// One source of truth for "what do we know about this contact's devices",
// shared by the contact-list popover (toggleDevicePopover) and the
// conversation info panel (renderInfoDevices) so the two can never
// silently disagree — same reasoning as x4dhDotInfo above.
//
// Union of knownDevices (seen on the wire) and x4dhSessions (has a
// session) — a device can be in one without the other. A session-only
// device simply has lastSeen 0.
//
// The `session` sub-object is an explicit WHITELIST. The stored session
// also carries key material (rootKey while at rk0, the chain state in gens) — nothing here may
// ever spread or serialise the session object itself.
function getDeviceRows(contactId) {
  const known    = state.knownDevices[contactId] || {};
  const sessions = state.x4dhSessions?.[contactId] || {};
  const ids      = new Set([...Object.keys(known), ...Object.keys(sessions)]);

  return Array.from(ids).map(deviceId => {
    const info = known[deviceId];
    const s    = sessions[deviceId];
    return {
      deviceId,
      isThisDevice: contactId === state.publicId && deviceId === state.deviceId,
      endpointId:   info?.endpointId || null,
      lastSeen:     info?.lastSeen   || 0,
      lastN:        info?.lastN      || 0,
      missing:      Array.isArray(info?.missing) ? info.missing : [],
      x4dh:         x4dhDotInfo(contactId, deviceId),
      chain:        x4dhChainInfo(contactId, deviceId),   // numbers and flags only — see meshchat.js
      session: s ? {
        stage:            s.stage,
        initiator:        s.initiator,
        sessionEpoch:     s.sessionEpoch,
        establishedAt:    s.establishedAt,
        upgradedAt:       s.upgradedAt,
        retryAttempts:    s.retryAttempts,
        retryExhaustedAt: s.retryExhaustedAt,
        lastRetryAt:      s.lastRetryAt,
      } : null,
    };
  }).sort((a, b) => b.lastSeen - a.lastSeen);   // most recent first
}

function toggleDevicePopover(id, li) {
  const pop = li.querySelector('.devicePopover[data-pop="' + id + '"]');
  if (!pop) return;
  const isOpen = pop.classList.contains("open");
  document.querySelectorAll(".devicePopover.open").forEach(p => p.classList.remove("open"));
  if (isOpen) return;
  const devices = getDeviceRows(id);
  pop.innerHTML = devices.length
    ? devices.map(d => {
        return `<div class="devicePopoverRow">` +
          `<span class="x4dhDot" style="background:${d.x4dh.color}" title="${esc(d.x4dh.title)}"></span>` +
          `<span>${esc(pid(d.deviceId))}</span>` +
          `<span class="devicePopoverDate">${d.lastSeen ? relativeDate(d.lastSeen) : "—"}${d.lastN ? " · n:" + d.lastN : ""}</span>` +
        `</div>`;
      }).join("")
    : '<div class="devicePopoverRow unknown">unknown</div>';
  pop.classList.add("open");
}

function renderContactList() {
  const list  = document.getElementById("contactList");
  list.innerHTML = "";
  const all   = Object.values(state.contacts);
  const blockedCount = all.filter(c => c.blocked).length;

  const toggleWrap = document.getElementById("showBlockedToggle");
  const toggleBtn  = document.getElementById("showBlockedBtn");
  if (blockedCount > 0) {
    toggleWrap.style.display = "block";
    toggleBtn.textContent = showBlocked
      ? `HIDE BLOCKED (${blockedCount})`
      : `SHOW BLOCKED (${blockedCount})`;
  } else {
    toggleWrap.style.display = "none";
    showBlocked = false;
  }

  all.sort((a,b) => (a.blocked ? 1 : 0) - (b.blocked ? 1 : 0)).forEach(c => {
    if (c.blocked && !showBlocked) return;

    const isMe  = c.publicId === state.publicId;
    const li    = document.createElement("li");
    li.className = "contactItem"
      + (state.currentChat === c.publicId ? " active" : "")
      + (c.blocked ? " blocked" : "");
    li.dataset.id = c.publicId;
    li.onclick    = () => openChat(c.publicId);
    const unread  = state.unread[c.publicId] || 0;
    const msgs    = c.messages || [];
    // Reactions — including the emoji:null RECEIVED auto-ack — are not
    // conversation content; renderMessages already excludes them the same
    // way before picking anything to show (they render as an overlay on
    // their target bubble instead). Left unfiltered here, an ack landing
    // after our last real message becomes array-last (later ts, no
    // ackDeviceId/ackN of its own to be causally spliced elsewhere), so
    // this picked THAT as "last" — a reaction has no .text, so the preview
    // went blank instead of continuing to show the actual last message.
    const visibleMsgs = msgs.filter(m => m.type !== "reaction");
    const last    = visibleMsgs[visibleMsgs.length - 1];
    const preview = last
      ? last.type === "audio"
        ? "🎤 audio message"
        : last.type === "image"
        ? "🖼 image"
        : last.type === "system"
        ? (SYSTEM_ICON[last.kind] || "•") + " " + systemMsgText(last).slice(0, 26) + (systemMsgText(last).length > 26 ? "…" : "")
        : (last.text || "").slice(0, 28) + (last.text?.length > 28 ? "…" : "")
      : "";
    const hasBackup = !!state.peerBackups[c.publicId];
    li.innerHTML =
      '<div class="contactAvatar">' + esc(c.name[0].toUpperCase()) + '</div>' +
      '<div class="contactInfo">' +
        '<div class="contactName">' + esc(c.name) +
          (isMe ? ' <span style="font-size:9px;color:var(--muted);letter-spacing:0.08em">YOU</span>' : '') +
          (hasBackup ? ' <span title="backup stored" style="font-size:9px;color:var(--muted);letter-spacing:0.04em">🗄</span>' : '') +
        '</div>' +
        '<div class="contactId">' + c.publicId.slice(0,16) + '…</div>' +
        (preview ? '<div class="contactPreview">' + esc(preview) + '</div>' : '') +
      '</div>' +
      (unread > 0 ? '<div class="unreadBadge">' + unread + '</div>' : '') +
      '<div class="contactStatus" data-dot-id="' + c.publicId + '"></div>' +
      '<button class="deviceInfoBtn" title="known devices" data-id="' + c.publicId + '">+</button>' +
      '<div class="devicePopover" data-pop="' + c.publicId + '"></div>';
    list.appendChild(li);
	li.querySelector(".deviceInfoBtn").onclick = (e) => { e.stopPropagation(); toggleDevicePopover(c.publicId, li); };
  });
}

function updateContactPreview() { renderContactList(); }

function updateChatRelayInfo(id) {
  const el = document.getElementById("chatHeaderRelay");
  if (!el) return;
  const c = state.contacts[id];
  const parts = [c?.lastRelay].filter(Boolean);
  if (parts.length) {
    el.textContent   = parts.join(" · ");
    el.style.display = "block";
  } else {
    el.style.display = "none";
  }
}

// Unsent input text per chat. Memory only, on purpose — never written to storage.
const chatDrafts = new Map();

function swapDraft(fromId, toId) {
  if (fromId === toId) return;
  const input = document.getElementById("chatInput");
  if (fromId) chatDrafts.set(fromId, input.value);
  input.value = chatDrafts.get(toId) || "";
}

// A pasted image waits above the input until SEND / Enter. One per chat, memory only.
const chatAttachments = new Map();   // contactId → { file, url }

function renderAttachment() {
  const bar = document.getElementById("attachBar");
  const att = chatAttachments.get(state.currentChat);
  bar.classList.toggle("open", !!att);
  const img = document.getElementById("attachThumb");
  if (att) img.src = att.url;
  else     img.removeAttribute("src");
  if (chatStick) scrollChatToBottom();   // the bar takes height away from the messages
}

function removeAttachment(id) {
  const att = chatAttachments.get(id);
  if (!att) return null;
  URL.revokeObjectURL(att.url);
  chatAttachments.delete(id);
  if (id === state.currentChat) renderAttachment();
  return att.file;
}

function stageAttachment(id, file) {
  removeAttachment(id);   // a second paste replaces the first
  chatAttachments.set(id, { file, url: URL.createObjectURL(file) });
  renderAttachment();
}

// used by sendMessage (meshchat.js): hands over the waiting image and clears the bar
function takeAttachment(id) { return removeAttachment(id); }

function openChat(id) {
  swapDraft(state.currentChat, id);
  state.currentChat = id;
  renderAttachment();
  state.unread[id]  = 0;
  document.getElementById("appContainer").classList.add("chatOpen");
  const c      = state.contacts[id];
  const nameEl = document.getElementById("chatHeaderName");
  const idEl   = document.getElementById("chatHeaderId");
  document.getElementById("emptyChat").style.display = "none";
  nameEl.style.display = idEl.style.display = "block";
  nameEl.textContent = c.name;
  idEl.textContent   = c.publicId.slice(0,16) + "…";
  updateChatRelayInfo(id);
  updateCallHeaderBtn(id);
  updateDataHeaderBtn(id);
  const menuBtn = document.getElementById("contactMenuBtn");
  const isMe    = c.publicId === state.publicId;
  // The ⋯ menu is for CONTACT actions (SYNC / EDIT / BLOCK). Your own chat has none —
  // everything about you or this device lives in the settings panel (see SETTINGS below).
  menuBtn.classList.toggle("visible", !isMe);
  document.addEventListener("click", () => {
    document.querySelectorAll(".devicePopover.open").forEach(p => p.classList.remove("open"));
  });
  if (!isMe) document.getElementById("blockToggleBtn").textContent = c.blocked ? "UNBLOCK" : "BLOCK";
  document.getElementById("contactDropdown").classList.remove("open");
  renderContactList();
  renderMessages();
  setChatInfoVisible(true);   // stays open/closed as it was — just reloads for this contact
  refreshChatInfo(id);
  document.getElementById("chatInput").focus();
}

/* ── missing-message banner — see recordKnownDevice (meshchat.js) for
   how `missing` gets populated (send-counter gap detection) and
   Roadmap.md for why this is display-only for now: no wire-level
   backfill request exists yet, and the sender may no longer even have
   the message locally (15-message retention in serialiseContacts()).
   Deliberately a single banner, not per-message placeholders spliced
   into the timeline — we don't know WHERE chronologically a message we
   never received belongs, only its device-relative n. ── */
function buildMissingBanner(contactId) {
  const contactDevices = Object.values(state.knownDevices[contactId] || {});
  const allMissing = contactDevices.flatMap(d => Array.isArray(d.missing) ? d.missing : []);
  if (!allMissing.length) return null;

  // This clears itself automatically the moment the actual message shows
  // up through ANY path — live, backup, restore, or manual sync (see
  // reconcileMissingDevices in meshchat.js), not just a literal resend.
  // The ✕ here is for the other case: no wire-level backfill request
  // exists yet (see Roadmap.md), and the sender's local retention is only
  // 15 messages per contact, so some gaps are permanent and nothing will
  // ever arrive to clear them on their own. Dismissing doesn't claim the
  // message was found — it just stops the warning.
  const wrap = document.createElement("div");
  wrap.style.cssText = "display:flex;align-items:center;justify-content:center;gap:6px;margin:2px 0";

  const banner = document.createElement("span");
  banner.className = "systemMsg";
  banner.style.cssText = "color:var(--danger);opacity:0.9;margin:0";
  banner.textContent = allMissing.length === 1
    ? `⚠ message #${allMissing[0]} not received yet`
    : `⚠ ${allMissing.length} messages not received yet (#${Math.min(...allMissing)}–#${Math.max(...allMissing)})`;
  wrap.appendChild(banner);

  const dismissBtn = document.createElement("button");
  dismissBtn.textContent = "✕";
  dismissBtn.title = "dismiss — this doesn't recover the message, just stops the warning";
  dismissBtn.style.cssText = "background:none;border:none;color:var(--muted);cursor:pointer;font-size:11px;padding:0 2px;opacity:0.6;line-height:1";
  dismissBtn.onclick = (e) => { e.stopPropagation(); dismissMissingWarning(contactId); };
  wrap.appendChild(dismissBtn);

  return wrap;
}

/* ══════════════════════════════════════════
   CHAT SCROLL — stay at the bottom while images arrive late
   Images are decrypted and decoded AFTER renderMessages() has already scrolled to the bottom, so each
   one grows the list afterwards and pushes the newest message out of view. The old fix asked, inside
   each image's onload, "is the distance to the bottom no more than THIS image's height (+40)?". With
   two or more images finishing in the same moment each one sees the combined growth of all of them,
   answers no, and nobody scrolls — the page "jumps up".
   Now it is an explicit intent instead of a distance guess: chatStick = "the reader is at the bottom".
   renderMessages() / scrollChatToBottom() set it; a scroll the READER makes clears it (scrolled up to
   read → stop following) or sets it again (back at the bottom). A scroll event where scrollTop has not
   moved since we last looked is not the reader: it is our own jump arriving a frame late, or the
   browser re-laying-out after an image grew — evaluated at that moment the list is taller than the
   view and would wrongly read as "scrolled away from the bottom", so those are skipped.
══════════════════════════════════════════ */
const CHAT_STICK_PX = 32;     // within this many px of the bottom still counts as "at the bottom"
let chatStick   = true;
let chatLastTop = 0;          // scrollTop as last seen by us — our own jumps and the reader's scrolls

function scrollChatToBottom() {
  const c = document.getElementById("chatMessages");
  if (!c) return;
  c.scrollTop = c.scrollHeight;
  chatLastTop = c.scrollTop;
  chatStick   = true;
}

(function wireChatScroll() {
  const c = document.getElementById("chatMessages");
  if (!c) return;
  c.addEventListener("scroll", () => {
    const top = c.scrollTop;
    if (Math.abs(top - chatLastTop) < 0.5) return;   // nothing moved — not the reader
    chatLastTop = top;
    chatStick   = c.scrollHeight - top - c.clientHeight < CHAT_STICK_PX;
  }, { passive: true });
})();

function renderMessages() {
  const container = document.getElementById("chatMessages");
  container.innerHTML = "";
  if (!state.currentChat) return;
  // Order is trusted as-is from storage — mergeMessages (meshchat-lib.js)
  // is the single source of truth for message order now, including
  // causal splicing (ackDeviceId/ackN), not just ts/id. A defensive
  // re-sort here used to be a genuine no-op, back when storage order was
  // always plain (ts, id) — it would now silently UNDO every causal
  // splice on every render, so it's gone rather than kept "just in case."
  const msgs = state.contacts[state.currentChat]?.messages || [];

  // filter out reaction messages — they render as overlays on their target bubbles
  const visible = msgs.filter(m => m.type !== "reaction");

  const missingBanner = buildMissingBanner(state.currentChat);

  if (!visible.length) {
    if (missingBanner) container.appendChild(missingBanner);
    const empty = document.createElement("div");
    empty.style.cssText = "color:var(--muted);font-size:12px;text-align:center;margin-top:40px;letter-spacing:0.1em";
    empty.textContent = "no messages yet";
    container.appendChild(empty);
    return;
  }

  if (missingBanner) container.appendChild(missingBanner);

  visible.forEach(m => {
    if (m.type === "system") {
      const sysWrap = document.createElement("div");
      sysWrap.className = "systemMsgWrap";
      const sysLine = document.createElement("div");
      sysLine.className = "systemMsg" + (m.valid === false ? " invalid" : "");
      const icon = SYSTEM_ICON[m.kind] || "•";
      const d = new Date(m.ts);
      const timeStr = d.toLocaleTimeString([], { hour:"2-digit", minute:"2-digit", hour12:false });
      sysLine.textContent = `${icon}  ${systemMsgText(m)}`
        + (m.valid === false ? "  ·  ⚠ unverified" : "")
        + `  ·  ${timeStr}`;
      sysWrap.appendChild(sysLine);
      container.appendChild(sysWrap);
      return;
    }

    const mine = m.from === state.publicId;
    const wrap = document.createElement("div");
    wrap.style.cssText = "display:flex;flex-direction:column;align-items:" + (mine ? "flex-end" : "flex-start");
    const bubble = document.createElement("div");
    bubble.className = "message " + (mine ? "mine" : "theirs") + (m.valid === false ? " invalid" : "");

    if (m.type === "audio") {
      if (m.expired || !audioCache[m.id]) {
        bubble.innerHTML = `<span style="color:var(--muted);font-size:12px">🎤 audio message (not available)</span>`;
      } else {
        // decrypt at render time — URL ready before user clicks play
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.style.maxWidth = "200px";
        getAudioUrl(m.id).then(url => {
          if (url) {
            audio.src = url;
            audio.addEventListener("ended", () => {
              URL.revokeObjectURL(url);
              audio.removeAttribute("src");
            }, { once: true });
          } else {
            bubble.innerHTML = `<span style="color:var(--muted);font-size:12px">🎤 audio message (unavailable)</span>`;
          }
        });
        bubble.appendChild(audio);
      }
    } else if (m.type === "image") {
      if (!imageCache[m.id]) {
        bubble.innerHTML = `<span style="color:var(--muted);font-size:12px">🖼 image (not available)</span>`;
      } else {
        const img = document.createElement("img");
        img.className = "msgImg";                 // size rules live in style.css (a fixed inline 200px stuck out of narrow bubbles)
        bubble.classList.add("hasImage");
        img.alt = "image";
		img.onload = () => { if (img.isConnected && chatStick) scrollChatToBottom(); };   // late-loading image: keep the bottom in view — see CHAT SCROLL above renderMessages
        (async () => {
          try {
            const plain = await decryptObject(state.encKey, imageCache[m.id].encBlob);
            const bytes = Uint8Array.from(atob(plain.data), c => c.charCodeAt(0));
            const blob  = new Blob([bytes], { type: plain.mimeType });
            img.src = URL.createObjectURL(blob);
          } catch(e) {
            bubble.innerHTML = `<span style="color:var(--muted);font-size:12px">🖼 image (unavailable)</span>`;
          }
        })();
        bubble.appendChild(img);
      }
    } else {
      // esc() first — m.text is untrusted (a decrypted message body from a
      // contact), and was previously handed straight to linkify() and then
      // innerHTML with no escaping at all. Any contact could send literal
      // markup (e.g. an <img onerror=...>) and have it execute in this
      // page — the same context holding state.contacts, sendMessage(),
      // addContact(), exportBackup(), etc. esc() neutralises &/</>, and
      // linkify's own URL regex still matches fine afterwards since a URL
      // never legitimately contains a literal < or > to begin with.
      bubble.innerHTML = linkify(esc(m.text || ""));
    }

    const meta   = document.createElement("div");
    meta.className   = "msgMeta";

    const infoBtn = document.createElement("button");
    infoBtn.className   = "packetInfoBtn";
    infoBtn.title       = "show raw packet";
    infoBtn.textContent = "ⓘ";
    infoBtn.onclick = (e) => { e.stopPropagation(); togglePacketInfo(m.id, wrap); };
    meta.appendChild(infoBtn);

    const metaText = document.createElement("span");
    const d      = new Date(m.ts);
    metaText.textContent = d.toLocaleDateString([], { month:"short", day:"numeric" }) + " "
                     + d.toLocaleTimeString([], { hour:"2-digit", minute:"2-digit" })
                     + (m.valid === false ? " · ⚠ unverified" : "");
    meta.appendChild(metaText);

    if (mine && m.type !== "reaction" && m.status) {
      const statusEl = document.createElement("span");
      statusEl.className   = "msgStatus" + (m.status === "failed" ? " failed" : "");
      statusEl.title       = STATUS_TITLE[m.status] || "";
      statusEl.textContent = (STATUS_GLYPH[m.status] || "") + (m.status === "waiting" ? " waiting for secure session…" : "");
      meta.appendChild(statusEl);
    }

    const infoPre = document.createElement("div");
    infoPre.className = "packetInfoPre";
    infoPre.style.display = "none";

    bubble.appendChild(buildReactionRow(m.id, msgs, mine));
    wrap.appendChild(bubble);
    wrap.appendChild(meta);
    wrap.appendChild(infoPre);
    container.appendChild(wrap);
  });
  scrollChatToBottom();
}

// Packet inspector (ⓘ) — two views, one renderer.
//
//   PACKET   (packetCache hit) — the wire envelope with the decrypted
//            payload spliced in where the ciphertext blob was, i.e.
//            "everything except the blob". packetCache (meshchat.js) is
//            in-memory only, populated at the same point each live
//            send/receive function already has both pieces in hand.
//
//   METADATA (no cache entry) — a message from before this session
//            (reload, or arrived via restore/backup/sync/self-sync rather
//            than a live send/receive) has no envelope or payload to show
//            any more, but the stored message object still carries what
//            receiveMessage / the send functions copied onto it (id,
//            deviceId, n, ack pointer, status, …). Shown as a METADATA
//            section in the same row style, with a note saying why the
//            wire packet is missing, rather than a bare "unavailable".
//            Only a message that can't be found in storage at all falls
//            back to the old unavailable notice.
//
// Everything rendered here goes through packetEscapeHTML — stored values
// originate from decrypted peer payloads and are untrusted. The message
// BODY is deliberately not shown in the metadata view, only its length:
// it's already in the bubble, and this is a metadata view.

const PACKET_SECTION_HEADINGS = { payload: "PAYLOAD", metadata: "METADATA" };

function packetEscapeHTML(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function packetRenderValue(value) {
  if (value === null) {
    return '<span class="mc-packet-null">null</span>';
  }

  if (typeof value === "object") {
    return '<pre class="mc-packet-nested">' +
      packetEscapeHTML(JSON.stringify(value, null, 2)) +
      '</pre>';
  }

  if (typeof value === "number") {
    return '<span class="mc-packet-number">' +
      packetEscapeHTML(value) +
      '</span>';
  }

  if (typeof value === "boolean") {
    return '<span class="mc-packet-boolean">' +
      packetEscapeHTML(value) +
      '</span>';
  }

  return '<span class="mc-packet-value">' +
    packetEscapeHTML(value) +
    '</span>';
}

// Keys listed in PACKET_SECTION_HEADINGS whose value is an object render as
// a headed section (rows nested inside) instead of a single row.
function packetRenderRows(object) {
  return Object.entries(object)
    .map(([key, value]) => {
      if (Object.prototype.hasOwnProperty.call(PACKET_SECTION_HEADINGS, key) &&
          value && typeof value === "object") {
        return '<div class="mc-packet-section">' +
          '<div class="mc-packet-heading">' + PACKET_SECTION_HEADINGS[key] + '</div>' +
          packetRenderRows(value) +
          '</div>';
      }

      return '<div class="mc-packet-row">' +
        '<span class="mc-packet-key">' +
        packetEscapeHTML(key) +
        '</span>' +
        '<div class="mc-packet-cell">' +
        packetRenderValue(value) +
        '</div>' +
        '</div>';
    })
    .join("");
}

function packetRenderBlock(display, note) {
  return '<div class="mc-packet-info">' +
    (note ? '<div class="mc-packet-unavailable">' + packetEscapeHTML(note) + '</div>' : '') +
    packetRenderRows(display) +
    '<details class="mc-packet-raw">' +
    '<summary>Show raw JSON</summary>' +
    '<pre>' +
    packetEscapeHTML(JSON.stringify(display, null, 2)) +
    '</pre>' +
    '</details>' +
    '</div>';
}

// The open chat first (that's where the ⓘ was clicked), then every other
// contact — cheap insurance in case the message lives under another thread.
function findStoredMessage(msgId) {
  const current = state.contacts[state.currentChat];
  const hit = current?.messages?.find(m => m.id === msgId);
  if (hit) return { msg: hit, contactId: state.currentChat };

  for (const [contactId, contact] of Object.entries(state.contacts)) {
    const found = contact.messages?.find(m => m.id === msgId);
    if (found) return { msg: found, contactId };
  }
  return null;
}

// Stored message → flat metadata object. Only fields that actually exist
// on the stored message are included (undefined is dropped; null is kept,
// since emoji:null is a meaningful "reaction cleared"). ackTrusted is
// local-only and never serialised, so it only shows up for messages that
// were acked this session.
function buildStoredMetadata(m, contactId) {
  const meta = {
    id:          m.id,
    type:        m.type || "text",
    direction:   m.from === state.publicId ? "sent" : "received",
    from:        m.from,
    chat:        contactId,
    ts:          m.ts,
    time:        Number.isFinite(m.ts) ? new Date(m.ts).toISOString() : undefined,
    status:      m.status,
    valid:       m.valid,
    deviceId:    m.deviceId,
    n:           m.n,
    ackDeviceId: m.ackDeviceId,
    ackN:        m.ackN,
    ackTrusted:  m.ackTrusted,
    kind:        m.kind,
    targetId:    m.targetId,
    emoji:       m.emoji,
    mimeType:    m.mimeType,
    textLength:  typeof m.text === "string" ? m.text.length : undefined,
  };

  for (const key of Object.keys(meta)) {
    if (meta[key] === undefined) delete meta[key];
  }
  return meta;
}

function formatPacketInfo(msgId) {
  const cached = packetCache[msgId];

  if (cached) {
    const { envelope, payload } = cached;

    const display = { ...envelope };
    delete display.blob;
    if (envelope?.blob?.h) display.chain = envelope.blob.h;   // R1 header { g, i, t }: generation, position, tag — no key material

    const sigBytes = tryBytes(display.sig);   // base64url string (0.6.4+) or int array (<= 0.6.3)
    if (sigBytes) display.sig = bytesToHex(sigBytes);

    const payloadDisplay = { ...payload };

    if (payloadDisplay.data) {
      payloadDisplay.data =
        `<${payloadDisplay.data.length} chars omitted>`;
    }

    display.payload = payloadDisplay;

    return packetRenderBlock(display, null);
  }

  const stored = findStoredMessage(msgId);

  if (!stored) {
    return '<div class="mc-packet-unavailable">' +
      'packet info unavailable — not cached this session' +
      '</div>';
  }

  return packetRenderBlock(
    { metadata: buildStoredMetadata(stored.msg, stored.contactId) },
    "wire packet not cached — showing stored metadata only"
  );
}

function togglePacketInfo(msgId, wrap) {
  const packetInf = wrap.querySelector(".packetInfoPre");
  if (!packetInf) return;
  const opening = packetInf.style.display === "none";
  if (opening) packetInf.innerHTML = formatPacketInfo(msgId);
  packetInf.style.display = opening ? "block" : "none";
}

/* ══════════════════════════════════════════
   CONVERSATION INFO PANEL — the big brother of the contact-list device
   popover. A slim toggle (v / ^) straddles the line between #chatHeader
   and the messages; it opens #chatInfoPanel as an OVERLAY on top of the
   message list (absolutely positioned inside #chatBody), so opening it
   never reflows the messages — images and scroll position stay put.
   Height is whatever the content needs, capped at 60% of the message
   area (style.css), scrolling beyond that.

   Nothing is stored here — every refresh reads live state. Refresh
   happens on open, on switching chat, on every call/data phase change
   (the header-button updaters call in), and on a slow tick for
   everything without a hook of its own (X4DH state, lastSeen, …). A
   refresh is skipped while text inside the panel is selected, so
   copying an id doesn't get wiped by the next tick.

   NEVER dump a session object here: state.x4dhSessions entries hold
   rootKey (at rk0) and the chain state (gens). Every field shown is explicitly whitelisted (see
   getDeviceRows). Same rule for the double ratchet when it lands —
   counters and indices only, never key material.

   Adding a section = one more entry in CHAT_INFO_SECTIONS.
══════════════════════════════════════════ */
const CHAT_INFO_REFRESH_MS = 3000;
let chatInfoOpen      = false;
let _chatInfoLastHtml = null;

// relativeDate (lib) counts in days — useless for "seen 12s ago".
function fmtAgo(ts) {
  if (!Number.isFinite(ts) || !ts) return "—";
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 5)     return "just now";
  if (s < 60)    return s + "s ago";
  if (s < 3600)  return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  return Math.floor(s / 86400) + "d ago";
}

function ciSection(title, bodyHtml) {
  return '<div class="mc-packet-section">' +
    '<div class="mc-packet-heading">' + packetEscapeHTML(title) + '</div>' +
    bodyHtml +
    '</div>';
}

function ciRow(key, value) {
  return '<div class="mc-packet-row">' +
    '<span class="mc-packet-key">' + packetEscapeHTML(key) + '</span>' +
    '<div class="mc-packet-cell">' + packetRenderValue(value) + '</div>' +
    '</div>';
}

function ciLine(key, value) {
  return '<div class="ci-line"><span>' + packetEscapeHTML(key) + '</span>' +
    '<span>' + packetEscapeHTML(value) + '</span></div>';
}

function renderInfoRoute(id) {
  const c = state.contacts[id];
  if (!c) return "";
  const isMe  = id === state.publicId;
  const heard = dotTimestamps[id];
  const rows  = [
    ciRow("id", c.publicId),
    ciRow("relay", c.lastRelay || "—"),
    isMe
      ? ciRow("this device", pid(state.deviceId) + " · endpoint " + pid(state.endpointId))
      : ciRow("last heard", heard ? fmtAgo(heard) : "—"),
    ciRow("messages", c.messages?.length || 0),
    ciRow("backup", state.peerBackups[id] ? "stored" : "none"),
  ];
  if (c.blocked) rows.push(ciRow("blocked", c.blockReason ? "yes (" + c.blockReason + ")" : "yes"));
  return ciSection("ROUTE", rows.join(""));
}

function ciDeviceBlock(d, contactId) {
  const s       = d.session;
  const missing = d.missing.length
    ? "#" + d.missing.slice(0, 8).join(", #") + (d.missing.length > 8 ? " +" + (d.missing.length - 8) : "")
    : "none";

  // status text comes from x4dhDotInfo (same wording as the dot's tooltip)
  const x4 = [d.x4dh.title.replace(/^X4DH:\s*/, "")];
  if (s) {
    x4.push(s.initiator ? "we proposed" : "they proposed");
    if (s.sessionEpoch)     x4.push("epoch " + pid(s.sessionEpoch));
    if (s.establishedAt)    x4.push("established " + fmtAgo(s.establishedAt));
    if (s.upgradedAt)       x4.push("upgraded " + fmtAgo(s.upgradedAt));
    if (s.retryAttempts)    x4.push("retries " + s.retryAttempts);
    if (s.retryExhaustedAt) x4.push("retries exhausted " + fmtAgo(s.retryExhaustedAt));
  }

  return '<div class="ci-device">' +
    '<div class="ci-device-head">' +
      '<span class="x4dhDot" style="background:' + packetEscapeHTML(d.x4dh.color) + '" title="' + packetEscapeHTML(d.x4dh.title) + '"></span>' +
      '<span class="ci-device-id">' + packetEscapeHTML(pid(d.deviceId)) + '</span>' +
      (d.isThisDevice ? '<span class="ci-tag">THIS DEVICE</span>' : '') +
      '<span class="ci-device-seen">seen ' + packetEscapeHTML(fmtAgo(d.lastSeen)) + (d.lastN ? ' · n:' + d.lastN : '') + '</span>' +
      // cold drop of this device's X4DH session — no confirmation, see the click handler below
      (s ? '<button type="button" data-drop-contact="' + packetEscapeHTML(contactId) + '" data-drop-device="' + packetEscapeHTML(d.deviceId) + '"' +
           ' title="drop this X4DH session (no confirmation)"' +
           ' style="background:none;border:1px solid #263b3d;color:#8babb0;font:inherit;line-height:1;padding:0 5px;cursor:pointer">\u00d7</button>' : '') +
    '</div>' +
    ciLine("endpoint", d.endpointId ? pid(d.endpointId) : "—") +
    ciLine("missing", missing) +
    ciLine("x4dh", x4.join(" · ")) +
    // R1 chain position — counters only, never key material (see the note above CHAT_INFO_REFRESH_MS)
    (d.chain ? ciLine("chain", "gen " + d.chain.gen + " · send #" + d.chain.sendN + " · recv #" + d.chain.recvN +
      (d.chain.skipped ? " · " + d.chain.skipped + " skipped" : "") + (d.chain.keepsRk0 ? " · rk0 kept" : "")) : '') +
    '</div>';
}

function renderInfoDevices(id) {
  const rows = getDeviceRows(id);
  const body = rows.length
    ? rows.map(d => ciDeviceBlock(d, id)).join("")
    : '<span class="mc-packet-null">no devices seen yet</span>';
  return ciSection("DEVICES (" + rows.length + ")", body);
}

function ciSessionRows(label, conn, pc, idField) {
  const phase = conn?.phase || "idle";
  const parts = [phase + (conn?.role ? " (" + conn.role + ")" : "")];
  if (phase !== "idle" && conn?.[idField]) parts.push(pid(conn[idField]));
  let out = ciRow(label, parts.join(" · "));
  if (pc) out += ciRow(label + " rtc", "conn " + pc.connectionState + " · ice " + pc.iceConnectionState + " · sig " + pc.signalingState);
  return out;
}

function renderInfoSessions(id) {
  const c = state.contacts[id];
  if (!c || id === state.publicId) return "";   // no calls / data tests to yourself
  // rtcConns / dataConns live in meshchat.js — fine, this only ever runs
  // long after every script has loaded.
  return ciSection("SESSIONS",
    ciSessionRows("call", c.call, rtcConns[id]?.pc,  "callId") +
    ciSessionRows("data", c.data, dataConns[id]?.pc, "sessionId"));
}

const CHAT_INFO_SECTIONS = [
  { id: "route",    render: renderInfoRoute    },
  { id: "devices",  render: renderInfoDevices  },
  { id: "sessions", render: renderInfoSessions },
  // { id: "ratchet", render: renderInfoRatchet }  — double ratchet: counters/indices only
];

function refreshChatInfo(contactId) {
  if (!chatInfoOpen) return;
  const id = state.currentChat;
  if (!id || !state.contacts[id]) return;
  if (contactId && contactId !== id) return;
  const panel = document.getElementById("chatInfoPanel");
  if (!panel) return;

  const sel = window.getSelection?.();
  if (sel && !sel.isCollapsed && panel.contains(sel.anchorNode)) return;

  // a broken section must not take the others down with it
  const html = CHAT_INFO_SECTIONS.map(sec => {
    try { return sec.render(id); }
    catch (e) {
      return ciSection(sec.id.toUpperCase(),
        '<span class="mc-packet-null">render error: ' + packetEscapeHTML(e.message) + '</span>');
    }
  }).join("");

  if (html === _chatInfoLastHtml) return;
  _chatInfoLastHtml = html;
  const top = panel.scrollTop;
  panel.innerHTML = html;
  panel.scrollTop = top;
}

function setChatInfoOpen(open) {
  chatInfoOpen = open;
  _chatInfoLastHtml = null;
  const btn   = document.getElementById("chatInfoToggle");
  const panel = document.getElementById("chatInfoPanel");
  if (btn) {
    btn.textContent = open ? "🢕" : "🢗";
    btn.title       = open ? "hide conversation details" : "show conversation details";
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  }
  if (panel) panel.classList.toggle("open", open && !!state.currentChat);
  if (open) refreshChatInfo();
}

// The toggle only exists while a chat is open. The open/closed choice
// itself survives switching chats (and deleting one), but not a reload.
function setChatInfoVisible(on) {
  document.getElementById("chatInfoToggleRow")?.classList.toggle("visible", on);
  document.getElementById("chatInfoPanel")?.classList.toggle("open", on && chatInfoOpen);
}

document.getElementById("chatInfoToggle")?.addEventListener("click", () => setChatInfoOpen(!chatInfoOpen));

// × on a device in DEVICES: drop that X4DH session, nothing else. No confirmation — a test tool.
// What follows is the ordinary recovery: the fixed initiator proposes again on the next packet from
// that device; if we are the responder, our next send goes out as a HELLO that does not list the
// session and the initiator re-proposes (see "HELLO session list" in meshchat.js).
document.getElementById("chatInfoPanel")?.addEventListener("click", async (e) => {
  const btn = e.target.closest?.("[data-drop-device]");
  if (!btn) return;
  const contactId = btn.dataset.dropContact, theirDeviceId = btn.dataset.dropDevice;
  if (!state.x4dhSessions[contactId]) return;
  await dropX4DHSession(contactId, theirDeviceId, "by hand");   // also clears retired generations, strikes and cached keys
  _chatInfoLastHtml = null;
  refreshChatInfo(contactId);
  renderContactList();
});
setInterval(() => { if (!document.hidden) refreshChatInfo(); }, CHAT_INFO_REFRESH_MS);

function openModal() {
  document.getElementById("modalContactName").value   = "";
  document.getElementById("modalContactKey").value    = "";
  document.getElementById("scanResult").textContent   = "";
  updateKeyHint();
  setQrMode("offline");   // always opens on the offline QR — a live token is only ever armed by an explicit choice
  switchTab("show");
  document.getElementById("modalOverlay").classList.add("open");
}
function closeModal() {
  if (scannerRunning) stopScanner();
  qrLiveStopTick();
  disarmQrLive("dialog closed", { notify: false });   // a live QR never outlives the dialog
  document.getElementById("modalOverlay").classList.remove("open");
}

// A pasted/scanned key carrying a token is a live QR: say so, since it only works for a short while.
function updateKeyHint() {
  const v = document.getElementById("modalContactKey").value.trim();
  const el = document.getElementById("modalKeyHint");
  if (!v.includes(QR_TOKEN_SEP)) { el.textContent = ""; return; }
  const { key } = parseOneWayKey(v);
  el.textContent = key
    ? "live QR — press ADD now: they add you automatically, but only for about 2 minutes after it was shown."
    : "this looks like a live QR but is damaged — scan or copy it again.";
}

function openExportModal() {
  document.getElementById("exportPassphrase").value   = "";
  document.getElementById("exportStatus").textContent = "";
  document.getElementById("exportOverlay").classList.add("open");
  document.getElementById("exportPassphrase").focus();
}
function closeExportModal() { document.getElementById("exportOverlay").classList.remove("open"); }

/* ══════════════════════════════════════════
   CONTACT ACTIONS (edit / block / delete)
══════════════════════════════════════════ */
function contactAction(action) {
  document.getElementById("contactDropdown").classList.remove("open");
  const c = state.contacts[state.currentChat];
  // migrate / burn are about YOU, not about the open chat — the settings panel calls them with none open
  if (!c && action !== "migrate" && action !== "burn") return;
  const title = document.getElementById("contactActionTitle");
  const body  = document.getElementById("contactActionBody");
  const btns  = document.getElementById("contactActionBtns");
  body.innerHTML = btns.innerHTML = "";

  if(action === "edit"){
    title.textContent="EDIT CONTACT";
    // contacts only: your own chat has no ⋯ menu, your settings are in the settings panel

    // info display
    const info = document.createElement("div");
    info.style.cssText = "font-size:10px;color:var(--muted);line-height:1.9;word-break:break-all;border:1px solid var(--border);padding:10px 12px;background:var(--bg)";
    info.innerHTML =
      `<strong style="color:var(--dim)">id</strong> ${esc(c.publicId)}<br>` +
      `<strong style="color:var(--dim)">key</strong> ${esc(c.shareableKey)}<br>` +
      `<strong style="color:var(--dim)">relay</strong> ${esc(c.lastRelay || "—")}<br>` +
      `<strong style="color:var(--dim)">msgs</strong> ${c.messages?.length || 0}<br>` +
      `<strong style="color:var(--dim)">blocked</strong> ${c.blocked ? "yes" + (c.blockReason ? ` (${esc(c.blockReason)})` : "") : "no"}`;
    body.appendChild(info);

    // Wrapping in a <form> helps Firefox honour autocomplete="off" outright.
    // Chrome largely ignores autocomplete="off" on login-heuristic fields by
    // design (since ~2014), so this alone won't stop it there — the readonly
    // trick below is what actually does the work for Chrome.
    const editForm = document.createElement("form");
    editForm.autocomplete = "off";
    editForm.style.cssText = "display:flex;flex-direction:column;gap:12px";
    editForm.onsubmit = (e) => e.preventDefault();
    body.appendChild(editForm);

    const nameInput = document.createElement("input");
    nameInput.value        = c.name;
    nameInput.placeholder  = "contact name";
    nameInput.name         = "mc-edit-name";
    nameInput.autocomplete = "off";
    editForm.appendChild(nameInput);

    // key field — not applicable to self. Changing your OWN key isn't a
    // contact edit, it's effectively a different identity (new encKey,
    // new derived publicId) — that's a re-login. (Your own contact is no
    // longer editable here at all; see SETTINGS.)
    const keyInput = document.createElement("input");
    keyInput.placeholder  = "paste new key to update (optional)";
    keyInput.name         = "mc-edit-key";
    keyInput.autocomplete = "off";
    keyInput.spellcheck   = false;
    editForm.appendChild(keyInput);

    // relay override — useful for contacts without wss in their key.
    // Chrome's credential-suggestion dropdown ignores autocomplete="off" on
    // fields it heuristically flags as login-related, but it never targets
    // readonly fields. Start readonly, drop it the instant the field is
    // focused (before any keystroke) — invisible to the user, but Chrome
    // never gets a chance to attach its autofill UI in the first place.
    // The randomized name suffix also means Chrome has never seen this
    // exact field before, so it has nothing to correlate against anyway.
    const relayInput = document.createElement("input");
    relayInput.type          = "url";
    relayInput.placeholder   = "relay wss override (optional)";
    relayInput.value         = c.lastRelay || "wss://";
    relayInput.name          = "mc-edit-relay-wss-" + Math.random().toString(36).slice(2, 8);
    relayInput.autocomplete  = "off";
    relayInput.spellcheck    = false;
    relayInput.autocapitalize = "off";
    relayInput.setAttribute("data-lpignore", "true");     // LastPass
    relayInput.setAttribute("data-1p-ignore", "true");    // 1Password
    relayInput.setAttribute("list", "relayDatalist");
    relayInput.readOnly = true;
    relayInput.addEventListener("focus", () => { relayInput.readOnly = false; }, { once: true });
    editForm.appendChild(relayInput);

    // datalist — unique WSS values collected from all contacts
    const datalist = document.createElement("datalist");
    datalist.id = "relayDatalist";
    const knownRelays = new Set();
    for (const contact of Object.values(state.contacts)) {
      if (contact.lastRelay && !knownRelays.has(contact.lastRelay)) {
        knownRelays.add(contact.lastRelay);
        const opt = document.createElement("option");
        opt.value = contact.lastRelay;
        datalist.appendChild(opt);
      }
    }
    body.appendChild(datalist);

    btns.innerHTML = '<button class="btn-cancel" data-close-action>CANCEL</button>' +
                     '<button class="btn-confirm" id="contactActionConfirm">SAVE</button>';
    document.getElementById("contactActionOverlay").classList.add("open");
    nameInput.focus();

    document.getElementById("contactActionConfirm").onclick = async () => {
      const val = nameInput.value.trim();
      if (!val) return;
      c.name = val;
      c.lastStateChange = Date.now();

      // relay override. "wss://" is only the field's placeholder-ish default for a
      // contact with no relay — leaving it untouched must not store it as a relay.
      let relayVal = relayInput.value.trim();
      if (relayVal === "wss://") relayVal = "";
      if (relayVal && relayVal !== c.lastRelay) {
        c.lastRelay = relayVal;
        mlog.info(`CONTACT    relay updated  ${pid(c.publicId)}  wss=${relayVal}`);
      } else if (!relayVal) {
        c.lastRelay = null;
      }

      const newKey = keyInput.value.trim();
      if (newKey) {
        try {
          const parts = newKey.split(".");
          if (parts.length < 2 || parts.length > 3) throw new Error("invalid key format");
          const x25519PublicKey = base64ToRaw(parts[0]);
          const signPublicKey   = base64ToRaw(parts[1]);
          if (x25519PublicKey.length !== 32 || signPublicKey.length !== 32) throw new Error("invalid key length");
          c.shareableKey    = newKey;
          c.encKey          = await deriveSharedAesKey(state.x25519Seed, x25519PublicKey);
          c.x25519PublicKey = x25519PublicKey;
          c.signPublicKey   = signPublicKey;
          if (parts.length === 3 && parts[2] && !relayVal) c.lastRelay = atob(parts[2]);
          mlog.info(`CONTACT    key updated  ${pid(c.publicId)}`);
        } catch(e) {
          mlog.warn("CONTACT    key update failed: " + e.message);
          return;
        }
      }

      await saveContacts();
      document.getElementById("chatHeaderName").textContent = val;
      updateChatRelayInfo(state.currentChat);
      renderContactList();
      closeContactAction();
    };
    nameInput.onkeydown = (e) => { if (e.key === "Enter") document.getElementById("contactActionConfirm").click(); };

  } else if (action === "block") {
    const blocking = !c.blocked;
    title.textContent = blocking ? "BLOCK CONTACT" : "UNBLOCK CONTACT";
    const hint = document.createElement("div");
    hint.className   = "hint";
    hint.textContent = blocking
      ? "You will stop receiving messages from this contact. You can unblock them at any time."
      : "You will start receiving messages from this contact again.";
    body.appendChild(hint);
    btns.innerHTML =
      '<button class="btn-cancel" data-close-action>CANCEL</button>' +
      '<button class="btn-confirm" id="contactActionConfirm">' + (blocking ? "BLOCK" : "UNBLOCK") + '</button>';
    document.getElementById("contactActionOverlay").classList.add("open");
    document.getElementById("contactActionConfirm").onclick = async () => {
      c.blocked = blocking; c.lastStateChange = Date.now();
      if (blocking) {
        // wipe local message history and any stored backup for this contact
        c.messages = [];
        if (state.peerBackups[c.publicId]) {
          delete state.peerBackups[c.publicId];
          savePeerBackups();
          mlog.info(`BLOCK      wiped backup  id=${pid(c.publicId)}`);
        }
        mlog.info(`BLOCK      wiped messages  id=${pid(c.publicId)}`);
      }
      await saveContacts();
      document.getElementById("blockToggleBtn").textContent = c.blocked ? "UNBLOCK" : "BLOCK";
      renderContactList(); closeContactAction();
    };

  } else if (action === "migrate") {

	  if (migrationLocked) {
	    title.textContent = "MIGRATE RELAY";
	    const hint = document.createElement("div");
	    hint.className = "hint";
	    hint.textContent = "A migration was just committed and the old relay is still being checked for stragglers. Try again in a few seconds.";
	    body.appendChild(hint);
	    btns.innerHTML = '<button class="btn-cancel" data-close-action>CLOSE</button>';
	    document.getElementById("contactActionOverlay").classList.add("open");
	    return;
	  }
    title.textContent = "MIGRATE RELAY";

    const hint = document.createElement("div");
    hint.className = "hint";
    hint.innerHTML =
      "Test a relay before migrating — only the <strong style='color:var(--text)'>most recently passed</strong> " +
      "test can be migrated to. On commit, all contacts and any other device of yours still at the old " +
      "relay are notified automatically.";
    body.appendChild(hint);

    const listWrap = document.createElement("div");
    listWrap.style.cssText = "display:flex;flex-direction:column;gap:8px;margin-top:4px";
    body.appendChild(listWrap);

    // Local to this modal's lifecycle — reset every time it opens. A pass
    // from a previous visit shouldn't silently authorize a migrate now;
    // the relay could be down by the time you come back.
    let lastTestedUrl = null;
    let testInFlight  = false;
    const rows = [];   // { getUrl, migrateBtn }

    function refreshMigrateButtons() {
      for (const row of rows) {
        const url = row.getUrl();
        row.migrateBtn.disabled = !(url && url === lastTestedUrl);
      }
    }

    function buildRow(fixedUrl, isManual) {
      const rowEl = document.createElement("div");
      rowEl.style.cssText = "display:flex;gap:6px;align-items:center";

      let getUrl;
      if (isManual) {
        const inputEl = document.createElement("input");
        inputEl.type            = "url";
        inputEl.value           = "wss://";
        inputEl.placeholder     = "manual relay wss://…";
        inputEl.name            = "mc-migrate-manual-" + Math.random().toString(36).slice(2, 8);
        inputEl.autocomplete    = "off";
        inputEl.spellcheck      = false;
        inputEl.autocapitalize  = "off";
        inputEl.setAttribute("data-lpignore", "true");
        inputEl.setAttribute("data-1p-ignore", "true");
        inputEl.readOnly = true;
        inputEl.addEventListener("focus", () => { inputEl.readOnly = false; }, { once: true });
        inputEl.style.flex = "1";
        inputEl.addEventListener("input", refreshMigrateButtons);
        rowEl.appendChild(inputEl);
        getUrl = () => inputEl.value.trim();
      } else {
        const labelEl = document.createElement("div");
        labelEl.textContent = fixedUrl;
        labelEl.style.cssText = "flex:1;font-size:11px;color:var(--dim);word-break:break-all";
        rowEl.appendChild(labelEl);
        getUrl = () => fixedUrl;
      }

      const statusEl = document.createElement("span");
      statusEl.textContent = "untested";
      statusEl.style.cssText = "font-size:9px;min-width:62px;text-align:center;color:var(--muted)";

      const testBtn = document.createElement("button");
      testBtn.className = "btn-alt";
      testBtn.textContent = "TEST";
      testBtn.style.cssText = "flex:0 0 auto;padding:6px 10px;font-size:10px";

      const migrateBtn = document.createElement("button");
      migrateBtn.className = "btn-confirm";
      migrateBtn.textContent = "MIGRATE";
      migrateBtn.style.cssText = "flex:0 0 auto;padding:6px 10px;font-size:10px";
      migrateBtn.disabled = true;

      testBtn.onclick = async () => {
        const url = getUrl();
        if (!url || url === "wss://") {
          statusEl.textContent = "enter a url";
          statusEl.style.color = "var(--danger)";
          return;
        }
        if (testInFlight) return;
        testInFlight = true;
        testBtn.disabled = true;
        // Starting ANY new test attempt immediately revokes whatever
        // passed before — trust is only "the one JUST tested," not "the
        // one that happened to pass at some earlier point." Without this,
        // retesting the same url and getting a failure this time wouldn't
        // actually disable its migrate button, since success was the only
        // thing ever writing to lastTestedUrl.
        lastTestedUrl = null;
        refreshMigrateButtons();
        statusEl.textContent = "testing…";
        statusEl.style.color = "var(--accent)";
        mlog.info(`MIGRATE    testing ${url}`);
        const result = await testRelayConnection(url);
        testInFlight = false;
        testBtn.disabled = false;
        if (result.ok) {
          lastTestedUrl = url;
          statusEl.textContent = "✓ passed";
          statusEl.style.color = "var(--online)";
          mlog.info(`MIGRATE    test passed  ${url}`);
        } else {
          statusEl.textContent = "✗ " + (result.reason || "failed");
          statusEl.style.color = "var(--danger)";
          mlog.warn(`MIGRATE    test failed  ${url}  reason=${result.reason}`);
        }
        refreshMigrateButtons();
      };

	  migrateBtn.onclick = () => {
	    const url = getUrl();
	    if (url !== lastTestedUrl) return;   // shouldn't be reachable — button would be disabled
	    showMigrateWarning(url);
	  };

      rowEl.appendChild(statusEl);
      rowEl.appendChild(testBtn);
      rowEl.appendChild(migrateBtn);
      rows.push({ getUrl, migrateBtn });
      return rowEl;
    }

    // Excludes our own current relay — migrating "to" where we already are
    // isn't a migration. Includes prevRelay (wherever we last migrated
    // FROM) even if no contact currently references it — once we've moved
    // away, nothing keeps that address in any contact's lastRelay, so
    // without this it could silently fall out of the known set entirely,
    // leaving no easy way back if the new relay turns out to be bad.
    const me           = state.contacts[state.publicId];
    const currentRelay = me?.lastRelay;
    const knownRelays  = new Set();
    for (const contact of Object.values(state.contacts)) {
      if (contact.lastRelay && contact.lastRelay !== currentRelay) knownRelays.add(contact.lastRelay);
    }
    if (me?.prevRelay && me.prevRelay !== currentRelay) knownRelays.add(me.prevRelay);
    for (const url of knownRelays) {
      listWrap.appendChild(buildRow(url, false));
    }
    listWrap.appendChild(buildRow(null, true));

    btns.innerHTML = '<button class="btn-cancel" data-close-action>CLOSE</button>';
    document.getElementById("contactActionOverlay").classList.add("open");
  } else if (action === "burn") {
    buildBurnPanel();
  }
}

function closeContactAction() {
  document.getElementById("contactActionOverlay").classList.remove("open");
}

// The CANCEL / CLOSE buttons of the simple contact dialogs (EDIT, BLOCK, and the two
// read-only views) are built with innerHTML and used to carry onclick="closeContactAction()".
// The page's Content-Security-Policy (index.html) forbids inline event-handler attributes, so
// they are marked data-close-action instead and one delegated listener on the static container
// does the closing. Deliberately NOT keyed on .btn-cancel: the MIGRATE / BURN dialogs build
// their own cancel buttons with their own handlers and must keep them.
document.getElementById("contactActionBtns").addEventListener("click", (e) => {
  if (e.target.closest("[data-close-action]")) closeContactAction();
});

function showMigrateWarning(url) {
  const title = document.getElementById("contactActionTitle");
  const body  = document.getElementById("contactActionBody");
  const btns  = document.getElementById("contactActionBtns");
  body.innerHTML = btns.innerHTML = "";

  title.textContent = "CONFIRM MIGRATION";

  const warn = document.createElement("div");
  warn.className = "hint";
  warn.style.cssText = "color:var(--danger);line-height:1.6";
  warn.textContent =
    "This takes effect immediately and cannot be undone — every contact and " +
    "any other device of yours will be notified and will start routing to the " +
    "new relay right away. If it turns out to be unreachable or misbehaving, " +
    "messages sent to you in the meantime may not reach you until you migrate again.";
  body.appendChild(warn);

  const cancelBtn = document.createElement("button");
  cancelBtn.className   = "btn-cancel";
  cancelBtn.textContent = "WAIT, NO!";
  cancelBtn.onclick     = () => contactAction("migrate");   // rebuilds the panel fresh

  const confirmBtn = document.createElement("button");
  confirmBtn.className   = "btn-confirm";
  confirmBtn.style.cssText = "background:var(--danger);border-color:var(--danger)";
  confirmBtn.textContent = "I KNOW WHAT I AM DOING";
  confirmBtn.onclick     = () => commitMigration(url);

  btns.appendChild(cancelBtn);
  btns.appendChild(confirmBtn);
}

function buildBurnPanel() {
  const title = document.getElementById("contactActionTitle");
  const body  = document.getElementById("contactActionBody");
  const btns  = document.getElementById("contactActionBtns");
  body.innerHTML = btns.innerHTML = "";

  title.textContent = "BURN IDENTITY";

  const hint = document.createElement("div");
  hint.className = "hint";
  hint.style.cssText = "line-height:1.6";
  hint.innerHTML =
    "This notifies every contact and any other device of yours, then wipes " +
    "<strong style='color:var(--text)'>all local data on this device</strong> — contacts, messages, backups, device identity — " +
    "and returns you to the login screen.<br><br>" +
    "<strong style='color:var(--danger)'>This is not real revocation.</strong> " +
    "Your identity is derived from your username and passphrase — anyone who still knows them " +
    "(including you) can log back in and it will work exactly as before. Burn only wipes what's local here " +
    "and asks contacts to stop trusting it; it cannot force that anywhere else.";
  body.appendChild(hint);

  const confirmInput = document.createElement("input");
  confirmInput.placeholder  = 'type BURN to continue';
  confirmInput.name         = "mc-burn-confirm";
  confirmInput.autocomplete = "off";
  confirmInput.spellcheck   = false;
  body.appendChild(confirmInput);

  const proceedBtn = document.createElement("button");
  proceedBtn.className   = "btn-confirm";
  proceedBtn.style.cssText = "background:var(--danger);border-color:var(--danger)";
  proceedBtn.textContent = "CONTINUE";
  proceedBtn.disabled    = true;

  confirmInput.addEventListener("input", () => {
    proceedBtn.disabled = confirmInput.value.trim() !== "BURN";
  });

  const cancelBtn = document.createElement("button");
  cancelBtn.className   = "btn-cancel";
  cancelBtn.textContent = "CANCEL";
  cancelBtn.onclick     = closeContactAction;

  proceedBtn.onclick = () => showBurnWarning();

  btns.appendChild(cancelBtn);
  btns.appendChild(proceedBtn);
  document.getElementById("contactActionOverlay").classList.add("open");
  confirmInput.focus();
}

function showBurnWarning() {
  const title = document.getElementById("contactActionTitle");
  const body  = document.getElementById("contactActionBody");
  const btns  = document.getElementById("contactActionBtns");
  body.innerHTML = btns.innerHTML = "";

  title.textContent = "ARE YOU SURE?!";

  const warn = document.createElement("div");
  warn.className = "hint";
  warn.style.cssText = "color:var(--danger);line-height:1.6";
  warn.textContent =
    "Last chance to back out. Once you continue, contacts are notified immediately, " +
    "this device is wiped, and you are logged out. There is no undo.";
  body.appendChild(warn);

  const cancelBtn = document.createElement("button");
  cancelBtn.className   = "btn-cancel";
  cancelBtn.textContent = "WAIT, NO!";
  cancelBtn.onclick     = buildBurnPanel;   // back to the type-to-confirm step, fresh

  const confirmBtn = document.createElement("button");
  confirmBtn.className   = "btn-confirm";
  confirmBtn.style.cssText = "background:var(--danger);border-color:var(--danger)";
  confirmBtn.textContent = "BURN IT DOWN";
  confirmBtn.onclick     = () => { closeContactAction(); commitBurn(); };

  btns.appendChild(cancelBtn);
  btns.appendChild(confirmBtn);
}
/* ══════════════════════════════════════════
   LOGIN
══════════════════════════════════════════ */
/* KDF progress (the Argon2id derivation in kdf-worker.js). The UI appears only when the
   worker actually starts (onBackend) — a remembered login never runs the KDF and never shows it.
   WASM has no progress, so the bar is indeterminate until/unless the pure-JS fallback reports
   percentages. Reasoned from the APIs, not yet observed on devices: the indeterminate -> pct
   switch, and how long the JS fallback takes on a phone. */
function kdfProgress() {
  const box = document.getElementById("kdfProgress"), bar = document.getElementById("kdfBar");
  const fill = document.getElementById("kdfFill"), label = document.getElementById("kdfLabel");
  const status = document.getElementById("loginStatus");
  const mib = Math.round(ARGON2_PARAMS.memoryKiB / 1024);
  return {
    opts: {
      onBackend(backend) {
        box.hidden = false;
        bar.classList.add("indeterminate");
        fill.style.width = "";
        if (backend === "wasm") {
          label.textContent = `WASM: calculating… (${mib} MiB, a few seconds)`;
        } else {
          label.textContent = `JS: calculating… (${mib} MiB — WebAssembly isn't available here, so this is the slower fallback; about 20 s on a phone)`;
        }
        mlog.info(`KDF        Argon2id ${mib} MiB t=${ARGON2_PARAMS.iterations} p=${ARGON2_PARAMS.parallelism}  backend=${backend}`);
      },
      onProgress(pct) {
        bar.classList.remove("indeterminate");
        fill.style.width = pct + "%";
        status.textContent = `deriving keys… ${pct}%`;
      },
    },
    hide() { box.hidden = true; },
  };
}

// What the person sees when the device can't give the KDF its memory. Also used by the backup export/import.
function kdfOomMessage() {
  return `not enough memory to derive your keys — this needs ${Math.round(ARGON2_PARAMS.memoryKiB / 1024)} MiB free. close other tabs and apps and try again, or use a device with more memory`;
}

document.getElementById("loginButton").onclick = async (e) => {
  e.preventDefault();
  const name   = document.getElementById("inputName").value.trim();
  const pass   = document.getElementById("inputPassphrase").value;
  const status = document.getElementById("loginStatus");
  if (!name || !pass) { status.textContent = "name and passphrase required"; return; }
  const btn = document.getElementById("loginButton");
  btn.disabled = true;
  status.textContent = "deriving keys…";
  const kdf = kdfProgress();
  try {
    const master = await deriveMasterSecretOrRemembered(name, pass, kdf.opts);   // meshchat-identity.js: stored master secret when auto-logging in, else the real KDF
    kdf.hide();
    const keys   = await hkdfExpand(master);
	state.user=name;
	state.keys=keys;
	// X25519 identity keypair — keys.x25519Seed is the private scalar,
	// NEVER shared. Only x25519PublicKey goes in the shareable address.
	// This is the actual fix: the address used to carry a raw AES key
	// (a secret every contact shared identically); now it carries a
	// genuine public key, and each pairwise AES key is derived fresh via
	// ECDH (deriveSharedAesKey, lib.js) — see addContact/deserialiseContacts.
	state.x25519Seed=keys.x25519Seed;
	const x25519PublicKey=x25519.getPublicKey(keys.x25519Seed);
	const signPublicKey=ed25519.getPublicKey(keys.signingKeySeed);
	// publicId binds BOTH keys (deriveIdentityPublicId, lib.js) — see the
	// comment there for why hashing only the X25519 key would be exploitable.
	state.publicId=await deriveIdentityPublicId(x25519PublicKey,signPublicKey);
	// one identity, one tab per browser profile — see meshchat-identity.js.
	// Before anything touches storage or the network.
	if (!(await claimIdentityOrAsk())) { status.textContent = "identity already open in another tab"; btn.disabled = false; return; }
	state.shareableKey=rawToBase64(x25519PublicKey)+"."+rawToBase64(signPublicKey);
	state.cryptoKey=await importEncKey(keys.backupKey);   // backupKey: also what leaves the device (peer backups, export) — not used for local storage any more
	// Local storage: its own derived key and four opaque entry names — see LOCAL STORAGE in
	// meshchat.js. Settings come first: the device seed (below) and this identity's theme live in them.
	state.storeKey=await importEncKey(keys.storageKeySeed);
	state.loc=await deriveStorageLocators(keys.storageLocatorSeed);
	await migrateLegacyStorage();   // old one-key-per-thing layout -> the four entries; no-op once done
	await loadSettings();
	applyTheme(loadTheme(), { pin: false });   // this identity's theme (or the last shown one) — see THEME above
	// "our own" AES key, for self-targeted traffic (multi-device sync,
	// mini-backups, etc.) — ECDH against our own public key. Deterministic,
	// same result on every device that logs into this identity.
	state.encKey=await deriveSharedAesKey(keys.x25519Seed,x25519PublicKey);
	// device identity — local-only, never backed up, never synced. Get-or-create
	// every boot: same device + same identity always yields the same id.
	// deviceId and endpointId are two SEPARATE derivations off this ONE seed —
	// deliberately unlinkable from each other (see deriveDeviceEndpointId,
	// lib.js). deviceId is what contacts learn; endpointId is what the relay
	// learns, for per-device addressing ("bob::laptop") without handing the
	// relay something a contact would also recognise.
	const deviceSeed = await getOrCreateDeviceSeed();
	state.deviceId  = await getOrCreateDeviceId(deviceSeed);
	state.endpointId = await deriveDeviceEndpointId(deviceSeed);
	mlog.info(`DEVICE     ${pid(state.deviceId)}  endpoint=${pid(state.endpointId)}`);

    await loadContacts();
	if(!state.contacts[state.publicId]){
	  state.contacts[state.publicId]={name:state.user+" (me)",publicId:state.publicId,shareableKey:state.shareableKey,encKey:state.encKey,x25519PublicKey,signPublicKey,messages:[]};
	}else{
	  // patch existing me contact with fresh 2-part key (wss segment appended later via relay_info)
	  state.contacts[state.publicId].shareableKey=state.shareableKey;
	  state.contacts[state.publicId].signPublicKey=signPublicKey;
	  state.contacts[state.publicId].x25519PublicKey=x25519PublicKey;
	  state.contacts[state.publicId].encKey=state.encKey;
	}
    await loadHeld();
	loadDeviceRegistry();
	await loadX4DHSessions();
	recordKnownDevice(state.publicId, state.deviceId);

    document.getElementById("loginScreen").style.display  = "none";
    document.getElementById("appContainer").style.display = "flex";
    mlog.info(`LOGIN      ${name}  ${pid(state.publicId)}`);
    renderContactList();
    connectSignal();
  } catch(e) { kdf.hide(); releaseIdentity(); status.textContent = e.code === "oom" ? kdfOomMessage() : (e.message || "error during login"); btn.disabled = false; }
};

/* ══════════════════════════════════════════
   SETTINGS — everything that is about YOU or THIS DEVICE, rather than about a
   conversation, in one panel (⚙ in the sidebar header, or tap your name there).
   Three scopes, three sections:
     THIS DEVICE  local, never synced     push · theme · backup/restore · log · logout
     IDENTITY     synced to your devices  relay (+ MIGRATE, which also tells your contacts)
     DANGER       BURN
   Contact-scoped actions (SYNC / EDIT / BLOCK) stay in the ⋯ menu on a contact; your own
   chat has no ⋯ menu. The markup is static in index.html because
   meshchat-identity.js wires #logoutBtn at load. Settings apply live — there is no SAVE
   button except for the relay, which restarts the connection.
   MIGRATE / BURN / BACKUP open their own dialogs on top of nothing: the panel closes first
   and is not re-opened afterwards.
══════════════════════════════════════════ */
function openSettings() {
  if (!state.publicId) return;                       // not logged in
  const me = state.contacts[state.publicId];
  document.getElementById("settingsWho").textContent = state.user + " · " + state.publicId.slice(0, 16) + "…";

  const supported = pushSupported();
  const push = document.getElementById("settingsPush");
  push.disabled = !supported;
  push.checked  = supported && loadPushPref();
  document.getElementById("settingsPushLabel").textContent =
    supported ? "push notifications on this device" : "push notifications — not supported in this browser";

  document.getElementById("settingsTheme").value = loadTheme();

  // Same Chrome credential-dropdown dodge as the EDIT relay field: readonly until focused.
  const relay = document.getElementById("settingsRelay");
  relay.value    = me?.lastRelay || "wss://";
  relay.readOnly = true;
  relay.addEventListener("focus", () => { relay.readOnly = false; }, { once: true });
  document.getElementById("settingsRelayStatus").textContent = "";

  document.getElementById("settingsOverlay").classList.add("open");
}
function closeSettings() { document.getElementById("settingsOverlay").classList.remove("open"); }

// Own relay override. Same fields the old EDIT-on-self touched (lastRelay + lastStateChange, then a
// reconnect) — no lastRelaySeen bump, no notice to contacts: that is what MIGRATE is for.
async function saveOwnRelay() {
  const me     = state.contacts[state.publicId];
  const status = document.getElementById("settingsRelayStatus");
  if (!me) return;
  let v = document.getElementById("settingsRelay").value.trim();
  if (v === "wss://") v = "";                        // untouched default = no override
  const next = v || null, prev = me.lastRelay || null;
  if (next === prev) { status.textContent = "unchanged"; return; }
  if (next && !/^wss?:\/\/\S+$/i.test(next)) { status.textContent = "must look like wss://host"; return; }
  me.lastRelay = next;
  me.lastStateChange = Date.now();
  mlog.info(`SETTINGS   own relay ${next ? "set  wss=" + next : "cleared (default relay)"}`);
  await saveContacts();
  if (state.currentChat) updateChatRelayInfo(state.currentChat);
  renderContactList();
  status.textContent = next ? "saved — reconnecting" : "cleared — reconnecting";
  rebootSignal();
}

(function wireSettings() {
  const $ = (id) => document.getElementById(id);
  const theme = $("settingsTheme");
  for (const [value, label] of Object.entries(THEMES)) {
    const o = document.createElement("option");
    o.value = value; o.textContent = label;
    theme.appendChild(o);
  }
  theme.addEventListener("change", () => applyTheme(theme.value));   // this identity, this device — see THEME above

  $("settingsPush").addEventListener("change", async (e) => {
    const chk = e.target;
    chk.disabled = true;
    try { await togglePushPref(chk.checked); }
    catch(err) { mlog.warn("SETTINGS   push toggle failed: " + err.message); chk.checked = loadPushPref(); }
    chk.disabled = !pushSupported();
  });

  $("settingsBackupBtn").onclick  = () => { closeSettings(); openExportModal(); };
  $("settingsLogBtn").onclick     = () => { closeSettings(); mlog.toggle(); };   // the log is docked in the page now — the settings overlay would cover it, so close that first (like BACKUP / MIGRATE)
  $("connectionStatus").onclick   = () => mlog.toggle();   // shortcut to the log
  $("connectionStatus").title     = "show / hide log";
  $("settingsRelaySave").onclick  = saveOwnRelay;
  $("settingsRelay").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); saveOwnRelay(); } });
  $("settingsMigrateBtn").onclick = () => { closeSettings(); contactAction("migrate"); };
  $("settingsBurnBtn").onclick    = () => { closeSettings(); contactAction("burn"); };
  $("settingsClose").onclick      = closeSettings;
  $("settingsOverlay").onclick    = (e) => { if (e.target === $("settingsOverlay")) closeSettings(); };
  $("settingsBtn").onclick        = openSettings;
  $("sidebarWho").onclick         = openSettings;
})();

/* ══════════════════════════════════════════
   EVENTS
══════════════════════════════════════════ */
document.getElementById("addContactBtn").onclick  = openModal;
document.getElementById("showBlockedBtn").onclick = toggleShowBlocked;
document.getElementById("modalCancel").onclick    = closeModal;
document.getElementById("exportCancel").onclick   = closeExportModal;
document.getElementById("syncBtn").onclick        = () => { if (state.currentChat) initiateExchange(state.currentChat); };
document.getElementById("myKeyBox").onclick       = () => {
  const t = document.getElementById("myKeyDisplay").textContent;   // what the QR currently encodes (address, or address~token in live mode)
  if (t && t !== "—") navigator.clipboard.writeText(t).catch(()=>{});
};
document.getElementById("modalContactKey").addEventListener("input", updateKeyHint);
document.getElementById("contactMenuBtn").onclick = (e) => {
  e.stopPropagation();
  document.getElementById("contactDropdown").classList.toggle("open");
};
document.addEventListener("click", () => {
  document.getElementById("contactDropdown").classList.remove("open");
});
document.getElementById("modalOverlay").onclick  = (e) => { if (e.target === document.getElementById("modalOverlay"))  closeModal(); };
document.getElementById("exportOverlay").onclick = (e) => { if (e.target === document.getElementById("exportOverlay")) closeExportModal(); };

document.getElementById("modalConfirm").onclick = async () => {
  const name    = document.getElementById("modalContactName").value.trim();
  const key     = document.getElementById("modalContactKey").value.trim();
  if (!name || !key) return;
  const res = await addContactViaQr(name, key);
  if (!res.ok) { document.getElementById("modalKeyHint").textContent = res.error; return; }
  closeModal();
  // showDataToast is just the generic toast despite its name
  if (res.oneWay) showDataToast(res.sent
    ? "introduction sent — they add you automatically if their live QR is still open"
    : "added, but the introduction couldn't be sent — are you connected?", res.sent);
};

document.getElementById("exportConfirm").onclick = async () => {
  const pass   = document.getElementById("exportPassphrase").value;
  const status = document.getElementById("exportStatus");
  if (!pass) { status.textContent = "passphrase required"; return; }
  try { status.textContent = "deriving key… (a few seconds)"; await exportBackup(pass); status.textContent = "exported!"; setTimeout(closeExportModal, MODAL_CLOSE_DELAY_MS); }
  catch(e) { status.textContent = "export failed: " + (e.code === "oom" ? kdfOomMessage() : e.message); }
};

document.getElementById("importConfirm").onclick = () => {
  const input = Object.assign(document.createElement("input"), { type: "file", accept: ".json" });
  input.onchange = async () => {
    const file   = input.files[0];
    const pass   = document.getElementById("exportPassphrase").value;
    const status = document.getElementById("exportStatus");
    if (!file) return;
    if (!pass) { status.textContent = "enter passphrase first"; return; }
    try { status.textContent = "deriving key… (a few seconds)"; await importBackup(file, pass); status.textContent = "restored!"; setTimeout(closeExportModal, MODAL_CLOSE_DELAY_MS); }
    // oom and kdf_version have messages worth showing; everything else stays the old catch-all (a wrong passphrase is a decrypt failure, indistinguishable from a bad file)
    catch(e) { status.textContent = e.code === "oom" ? "restore failed — " + kdfOomMessage() : e.code === "kdf_version" ? "restore failed — " + e.message : "restore failed — wrong passphrase or file?"; }
  };
  input.click();
};

document.getElementById("sendButton").onclick  = () => sendMessage();
document.getElementById("chatInput").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMessage(); } };

// audio button — push to talk
const audioBtn = document.getElementById("audioBtn");
if (audioBtn) {
  audioBtn.addEventListener("mousedown",  () => startAudioRecord());
  audioBtn.addEventListener("mouseup",    () => stopAudioRecord());
  audioBtn.addEventListener("touchstart", e => { e.preventDefault(); startAudioRecord(); });
  audioBtn.addEventListener("touchend",   e => { e.preventDefault(); stopAudioRecord(); });
}

// image button
const imageBtn   = document.getElementById("imageBtn");
const imageInput = document.getElementById("imageInput");
if (imageBtn && imageInput) {
  imageBtn.addEventListener("click", () => { if (state.currentChat) imageInput.click(); });
  imageInput.addEventListener("change", () => {
    const file = imageInput.files[0];
    if (file) { sendImageMessage(file); imageInput.value = ""; }
  });
}
document.getElementById("attachRemove").onclick = () => {
  removeAttachment(state.currentChat);
  document.getElementById("chatInput").focus();
};
document.getElementById("chatInput").addEventListener("keydown", (e) => {
  if (e.key === "Escape") removeAttachment(state.currentChat);
});
document.getElementById("chatInput").addEventListener("paste", (e) => {
  if (!state.currentChat) return;
  const items = e.clipboardData?.items;
  if (!items) return;
  for (const item of items) {
    if (item.type.startsWith("image/")) {
      e.preventDefault();
      const file = item.getAsFile();
      if (file && state.contacts[state.currentChat]?.encKey) stageAttachment(state.currentChat, file);
      return;
    }
  }
  // no image item found — fall through to normal text paste
});
setRandomLoginNotice();

/* ══════════════════════════════════════════
   LOGIN — passphrase entropy meter
   Moved out of index.html's inline <script> blocks. The pure
   calculation functions (calcEntropy, usernameEntropy,
   estimateCrackTimeBits, linguisticPenalty) live in lib.js;
   this is just the DOM wiring on top of them.
══════════════════════════════════════════ */
function togglePw(el) {
  document.getElementById("inputPassphrase").type =
    el.checked ? "text" : "password";
}

function updateEntr() {
  const user = document.getElementById('inputName').value;
  const pass = document.getElementById('inputPassphrase').value;

  let entropyPass = calcEntropy(pass);
  let entropyUser = usernameEntropy(user);

  let entropy = entropyPass + entropyUser;
  entropy -= linguisticPenalty(pass);
  entropy = Math.max(entropy, 0);

  // penalty if username appears inside password
  if (user && pass.toLowerCase().includes(user.toLowerCase())) {
    entropy *= 0.7;
  }

  const crack = estimateCrackTimeBits(entropy);

  let bar = document.getElementById('barEntr');
  let label = document.getElementById('labelEntr');

  let percent = Math.min(entropy / 120 * 100, 100);

  let color = "black";
  if (entropy < 20) color = "black";
  else if (entropy < 40) color = "red";
  else if (entropy < 60) color = "orange";
  else if (entropy < 80) color = "yellow";
  else color = "green";

  bar.style.width = percent + "%";
  bar.style.background = color;

  let crackText;

  if (crack.seconds > 1e17) {
    crackText = ">> heat death of universe";
  } else {
    crackText = `${crack.value.toExponential(2)} ${crack.unit}`;
  }

  label.textContent =
`entropy: ${entropy.toFixed(1)} bits
brute force: ${crackText}`;
}

document.getElementById('inputName').addEventListener('input', updateEntr);
document.getElementById('inputPassphrase').addEventListener('input', updateEntr);