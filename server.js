process.on("uncaughtException", (err) => {
  console.error("[GUARD] uncaughtException:", err?.message || err);
});

process.on("unhandledRejection", (reason) => {
  console.error("[GUARD] unhandledRejection:", reason?.message || reason);
});

const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const pino = require("pino");
const {
  default: makeWASocket,
  useMultiFileAuthState,
  fetchLatestBaileysVersion,
  DisconnectReason,
  makeCacheableSignalKeyStore
} = require("@whiskeysockets/baileys");

let MongoClient = null;
try {
  ({ MongoClient } = require("mongodb"));
} catch (_) {
  MongoClient = null;
}

const app = express();
app.use(express.json({ limit: "8mb" }));
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 10000;
const AUTH_DIR = path.join(__dirname, "auth_info");
const DATA_FILE = path.join(__dirname, "fx_store.json");
const PAIR_PHONE = (process.env.WA_PAIR_PHONE || "").replace(/\D/g, "");
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(24).toString("hex");
const TV_WEBHOOK_SECRET = process.env.TV_WEBHOOK_SECRET || "";

// In-memory store + optional JSON file / MongoDB persistence
let store = {
  users: [], // { id, phone, email, passwordHash, verified, displayName, avatarUrl, trades, updatedAt }
  otps: {},  // phone -> { code, expiresAt }
  sessions: {} // token -> userId
};

let dbCollection = null;

function loadLocalStore() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      store = {
        users: Array.isArray(parsed.users) ? parsed.users : [],
        otps: parsed.otps && typeof parsed.otps === "object" ? parsed.otps : {},
        sessions: parsed.sessions && typeof parsed.sessions === "object" ? parsed.sessions : {}
      };
    }
  } catch (e) {
    console.error("[STORE] Local read warning:", e?.message || e);
  }
}

async function initStore() {
  loadLocalStore();
  const uri = process.env.MONGODB_URI;
  if (uri && MongoClient) {
    try {
      const client = new MongoClient(uri);
      await client.connect();
      const db = client.db(process.env.MONGODB_DB || "fx_liquid_glass");
      dbCollection = db.collection("app_state");
      const doc = await dbCollection.findOne({ _id: "main_state" });
      if (doc) {
        store = {
          users: Array.isArray(doc.users) ? doc.users : store.users,
          otps: doc.otps && typeof doc.otps === "object" ? doc.otps : store.otps,
          sessions: doc.sessions && typeof doc.sessions === "object" ? doc.sessions : store.sessions
        };
      }
      console.log("[STORE] Connected to MongoDB.");
    } catch (e) {
      console.error("[STORE] MongoDB fallback to local/memory:", e?.message || e);
    }
  }
}

async function persistStore() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(store, null, 2));
  } catch (_) {}
  if (dbCollection) {
    try {
      await dbCollection.updateOne(
        { _id: "main_state" },
        {
          $set: {
            users: store.users,
            otps: store.otps,
            sessions: store.sessions,
            updatedAt: new Date().toISOString()
          }
        },
        { upsert: true }
      );
    } catch (e) {
      console.error("[STORE] Mongo save error:", e?.message || e);
    }
  }
}

function normalizePhoneDigits(raw) {
  let digits = String(raw || "").replace(/\D/g, "");
  if (digits.startsWith("0") && digits.length === 11) {
    digits = "234" + digits.slice(1);
  }
  return digits;
}

function formatWhatsAppJid(rawPhone) {
  const digits = normalizePhoneDigits(rawPhone);
  return digits ? `${digits}@s.whatsapp.net` : "";
}

function hashPassword(password) {
  const salt = crypto.randomBytes(12).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, key] = storedHash.split(":");
  const keyBuf = Buffer.from(key, "hex");
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function sanitizeUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    phone: u.phone,
    email: u.email,
    verified: Boolean(u.verified),
    displayName: u.displayName || u.email.split("@")[0],
    avatarUrl: u.avatarUrl || ""
  };
}

function createSessionToken(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  store.sessions[token] = userId;
  return token;
}

function getUserFromRequest(req) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  const userId = store.sessions[token];
  if (!userId) return null;
  return store.users.find((u) => u.id === userId) || null;
}

async function findUserByEmail(email) {
  const target = String(email || "").trim().toLowerCase();
  return store.users.find((u) => String(u.email || "").toLowerCase() === target) || null;
}

async function saveUserTrades(userId, newTrades) {
  const idx = store.users.findIndex((u) => u.id === userId);
  if (idx === -1) return;
  store.users[idx].trades = Array.isArray(newTrades) ? newTrades : [];
  store.users[idx].updatedAt = new Date().toISOString();
  await persistStore();
}

// WhatsApp Baileys Socket State
let sock = null;
let socketReady = false;
let pairingRequested = false;
let reconnectTimer = null;

async function startWhatsAppSocket() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }

  try {
    fs.mkdirSync(AUTH_DIR, { recursive: true });
    const { state, saveCreds } = await useMultiFileAuthState(AUTH_DIR);
    const { version } = await fetchLatestBaileysVersion().catch(() => ({ version: [2, 3000, 1015901307] }));

    console.log(`[WA] Initializing WhatsApp socket with WA version: ${version.join(".")}`);

    sock = makeWASocket({
      version,
      logger: pino({ level: "silent" }),
      printQRInTerminal: false,
      browser: ["Ubuntu", "Chrome", "20.0.04"],
      auth: {
        creds: state.creds,
        keys: makeCacheableSignalKeyStore(state.keys, pino({ level: "silent" }))
      },
      getMessage: async () => ({ conversation: "" })
    });

    sock.ev.on("creds.update", async () => {
      try {
        await saveCreds();
      } catch (e) {
        console.error("[WA] saveCreds warning:", e?.message || e);
      }
    });

    sock.ev.on("connection.update", async (update) => {
      const { connection, lastDisconnect } = update;

      if (connection === "connecting" && !state.creds.registered && !pairingRequested) {
        const targetPhone = PAIR_PHONE;
        if (targetPhone) {
          pairingRequested = true;
          setTimeout(async () => {
            try {
              if (sock && !sock.authState.creds.registered) {
                const code = await sock.requestPairingCode(targetPhone);
                console.log(`[WA] WHATSAPP PAIRING CODE (${targetPhone}): ${code}`);
              }
            } catch (e) {
              pairingRequested = false;
              console.error("[WA] Pairing code error:", e?.message || e);
            }
          }, 2500);
        } else {
          console.log("[WA] Tip: Set WA_PAIR_PHONE env var (e.g. 23480...) to auto-request a pairing code on startup.");
        }
      }

      if (connection === "open") {
        socketReady = true;
        pairingRequested = false;
        console.log("[WA] WhatsApp connection OPEN & ready for OTPs.");
      }

      if (connection === "close") {
        socketReady = false;
        pairingRequested = false;
        const statusCode = lastDisconnect?.error?.output?.statusCode;
        const shouldReconnect = statusCode !== DisconnectReason.loggedOut;
        console.log(`[WA] Connection closed (code ${statusCode}). Reconnect: ${shouldReconnect}`);
        if (shouldReconnect) {
          reconnectTimer = setTimeout(() => {
            startWhatsAppSocket().catch((e) => console.error("[WA] Restart error:", e?.message || e));
          }, 4000);
        }
      }
    });
  } catch (err) {
    socketReady = false;
    console.error("[WA] Socket init failed:", err?.message || err);
    reconnectTimer = setTimeout(() => {
      startWhatsAppSocket().catch(() => {});
    }, 5000);
  }
}

// Auth Routes
app.post("/api/auth/signup", async (req, res) => {
  try {
    const cleanPhone = normalizePhoneDigits(req.body?.phone);
    const cleanEmail = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");

    if (!cleanPhone || cleanPhone.length < 10) {
      return res.status(400).json({ error: "Enter a valid WhatsApp number (e.g. 2348012345678)." });
    }
    if (!cleanEmail || !cleanEmail.includes("@")) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters." });
    }

    if (!sock || !socketReady || !sock.user) {
      return res.status(503).json({
        error: "WhatsApp socket is not connected yet. Link your pairing code first and wait for OPEN."
      });
    }

    const jid = formatWhatsAppJid(cleanPhone);
    const [waCheck] = await sock.onWhatsApp(jid).catch(() => []);
    if (!waCheck || !waCheck.exists) {
      return res.status(400).json({
        error: `Number ${cleanPhone} is not active on WhatsApp.`
      });
    }

    const otp = String(crypto.randomInt(100000, 999999));
    store.otps[cleanPhone] = {
      code: otp,
      expiresAt: Date.now() + 10 * 60 * 1000
    };

    let existing = store.users.find(
      (u) => u.phone === cleanPhone || String(u.email || "").toLowerCase() === cleanEmail
    );
    if (!existing) {
      existing = {
        id: crypto.randomUUID(),
        phone: cleanPhone,
        email: cleanEmail,
        passwordHash: hashPassword(password),
        verified: false,
        displayName: cleanEmail.split("@")[0],
        avatarUrl: "",
        trades: [],
        updatedAt: new Date().toISOString()
      };
      store.users.push(existing);
    } else {
      existing.phone = cleanPhone;
      existing.email = cleanEmail;
      existing.passwordHash = hashPassword(password);
      existing.updatedAt = new Date().toISOString();
    }

    await persistStore();

    await sock.sendMessage(waCheck.jid, {
      text: `Your *FX Liquid Glass* verification OTP is: *${otp}*\nExpires in 10 minutes.`
    });

    return res.json({
      ok: true,
      message: `OTP sent to WhatsApp (${cleanPhone}).`
    });
  } catch (err) {
    console.error("[AUTH] Error sending OTP:", err);
    return res.status(500).json({
      error: `Failed to send WhatsApp OTP: ${err?.message || "bad-request"}`
    });
  }
});

app.post("/api/auth/verify-otp", async (req, res) => {
  try {
    const cleanPhone = normalizePhoneDigits(req.body?.phone);
    const code = String(req.body?.otp || "").trim();

    const record = store.otps[cleanPhone];
    if (!record || Date.now() > record.expiresAt || record.code !== code) {
      return res.status(400).json({ error: "Invalid or expired OTP." });
    }

    const user = store.users.find((u) => u.phone === cleanPhone);
    if (!user) {
      return res.status(404).json({ error: "Account not found." });
    }

    user.verified = true;
    user.updatedAt = new Date().toISOString();
    delete store.otps[cleanPhone];

    const token = createSessionToken(user.id);
    await persistStore();

    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
      trades: user.trades || []
    });
  } catch (err) {
    console.error("[AUTH] Verify OTP error:", err);
    return res.status(500).json({ error: "Failed to verify OTP." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const rawId = String(req.body?.identifier || "").trim();
    const password = String(req.body?.password || "");
    const normalizedPhone = normalizePhoneDigits(rawId);
    const normalizedEmail = rawId.toLowerCase();

    const user = store.users.find(
      (u) =>
        String(u.email || "").toLowerCase() === normalizedEmail ||
        (normalizedPhone && u.phone === normalizedPhone)
    );

    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: "Invalid credentials." });
    }

    const token = createSessionToken(user.id);
    await persistStore();

    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
      trades: user.trades || []
    });
  } catch (err) {
    console.error("[AUTH] Login error:", err);
    return res.status(500).json({ error: "Login error." });
  }
});

app.get("/api/session", (req, res) => {
  const user = getUserFromRequest(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: "Session expired." });
  }
  return res.json({
    ok: true,
    user: sanitizeUser(user),
    trades: user.trades || []
  });
});

app.put("/api/profile", async (req, res) => {
  try {
    const user = getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: "Unauthorized" });

    if (typeof req.body?.displayName === "string" && req.body.displayName.trim()) {
      user.displayName = req.body.displayName.trim();
    }
    if (typeof req.body?.avatarUrl === "string") {
      user.avatarUrl = req.body.avatarUrl;
    }
    user.updatedAt = new Date().toISOString();
    await persistStore();

    return res.json({ ok: true, user: sanitizeUser(user) });
  } catch (err) {
    console.error("[PROFILE] Update error:", err);
    return res.status(500).json({ error: "Failed to save profile." });
  }
});

app.put("/api/trades", async (req, res) => {
  try {
    const user = getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: "Unauthorized" });

    const incoming = Array.isArray(req.body?.trades) ? req.body.trades : [];
    await saveUserTrades(user.id, incoming);
    return res.json({ ok: true, count: incoming.length });
  } catch (err) {
    console.error("[TRADES] Save error:", err);
    return res.status(500).json({ error: "Failed to save trades." });
  }
});

// Email-matched Webhook Endpoint
app.post("/api/webhooks/tradingview", async (req, res) => {
  try {
    const {
      email,
      secret,
      pair,
      side,
      status,
      entry,
      sl,
      tp,
      exit,
      pips,
      rr,
      setup,
      notes
    } = req.body || {};

    if (TV_WEBHOOK_SECRET && secret !== TV_WEBHOOK_SECRET) {
      return res.status(401).json({ error: "Invalid webhook secret" });
    }
    if (!email || !pair) {
      return res.status(400).json({ error: "email and pair are required" });
    }

    const user = await findUserByEmail(email);
    if (!user) {
      return res.status(404).json({ error: "No account found for that email" });
    }

    const cleanPair = String(pair).trim().toUpperCase();
    const cleanSide = String(side || "Buy").toLowerCase().includes("sell") ? "Sell" : "Buy";
    const cleanStatus = ["RUNNING", "WIN", "LOSS"].includes(String(status || "").toUpperCase())
      ? String(status).toUpperCase()
      : "RUNNING";

    const today = new Date().toISOString().slice(0, 10);
    const userTrades = Array.isArray(user.trades) ? [...user.trades] : [];

    const runningIdx =
      cleanStatus !== "RUNNING"
        ? userTrades.findIndex((t) => t.outcome === "RUNNING" && t.pair === cleanPair)
        : -1;

    if (runningIdx !== -1) {
      const existing = userTrades[runningIdx];
      const numRR = Math.abs(Number(rr ?? existing.plannedRR ?? 1));
      const numPips = Math.abs(
        Number(pips ?? (cleanStatus === "WIN" ? existing.plannedTpPips : existing.plannedSlPips) ?? 0)
      );

      userTrades[runningIdx] = {
        ...existing,
        outcome: cleanStatus,
        exit: exit != null ? String(exit) : existing.exit || "",
        r: cleanStatus === "WIN" ? numRR : -numRR,
        pips: cleanStatus === "WIN" ? numPips : -numPips,
        notes: `${existing.notes || ""} • Closed ${cleanStatus}`.trim()
      };
    } else {
      const numRR = Math.abs(Number(rr ?? 1));
      const numPips = Math.abs(Number(pips ?? 0));

      userTrades.unshift({
        id: Date.now(),
        date: today,
        pair: cleanPair,
        side: cleanSide,
        session: "Webhook",
        outcome: cleanStatus,
        r: cleanStatus === "RUNNING" ? 0 : cleanStatus === "WIN" ? numRR : -numRR,
        plannedRR: numRR,
        pips: cleanStatus === "RUNNING" ? 0 : cleanStatus === "WIN" ? numPips : -numPips,
        plannedTpPips: cleanStatus === "WIN" ? numPips : 0,
        plannedSlPips: cleanStatus === "LOSS" ? numPips : 0,
        entry: entry != null ? String(entry) : "",
        sl: sl != null ? String(sl) : "",
        tp: tp != null ? String(tp) : "",
        exit: exit != null ? String(exit) : "",
        setup: setup || "Position Signal",
        notes: notes || `Logged for ${email}`
      });
    }

    await saveUserTrades(user.id, userTrades);
    return res.json({ ok: true, count: userTrades.length });
  } catch (err) {
    console.error("[WEBHOOK] Error:", err);
    return res.status(500).json({ error: "Server error processing webhook" });
  }
});

// Fallback to frontend
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

(async () => {
  await initStore();
  app.listen(PORT, () => {
    console.log(`Live server listening on port ${PORT}`);
  });
  await startWhatsAppSocket();
})();
