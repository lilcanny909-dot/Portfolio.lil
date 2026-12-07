process.on("uncaughtException", (err) => {
  console.error("[GUARD] uncaughtException:", err?.message || err);
});

process.on("unhandledRejection", (reason) => {
  console.error("[GUARD] unhandledRejection:", reason?.message || reason);
});

import path from "path";
import fs from "fs";
import crypto from "crypto";
import { fileURLToPath } from "url";
import express from "express";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let MongoClient = null;
try {
  ({ MongoClient } = await import("mongodb"));
} catch (_) {
  MongoClient = null;
}

const app = express();
app.use(express.json({ limit: "8mb" }));
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 10000;
const DATA_FILE = path.join(__dirname, "fx_store.json");
const TV_WEBHOOK_SECRET = process.env.TV_WEBHOOK_SECRET || "";

let store = {
  users: [],
  sessions: {}
};

let dbCollection = null;

function loadLocalStore() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      store = {
        users: Array.isArray(parsed.users) ? parsed.users : [],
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
    email: u.email,
    phone: u.phone || "",
    verified: true,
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

// Instant Sign Up (No OTP)
app.post("/api/auth/signup", async (req, res) => {
  try {
    const cleanEmail = String(req.body?.email || "").trim().toLowerCase();
    const cleanPhone = String(req.body?.phone || "").replace(/\D/g, "");
    const password = String(req.body?.password || "");

    if (!cleanEmail || !cleanEmail.includes("@")) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: "Password must be at least 6 characters." });
    }

    let user = store.users.find((u) => String(u.email || "").toLowerCase() === cleanEmail);
    if (user) {
      return res.status(409).json({ error: "Email already registered. Switch to Log In." });
    }

    user = {
      id: crypto.randomUUID(),
      email: cleanEmail,
      phone: cleanPhone,
      passwordHash: hashPassword(password),
      verified: true,
      displayName: cleanEmail.split("@")[0],
      avatarUrl: "",
      trades: [],
      updatedAt: new Date().toISOString()
    };

    store.users.push(user);
    const token = createSessionToken(user.id);
    await persistStore();

    return res.json({
      ok: true,
      token,
      user: sanitizeUser(user),
      trades: user.trades || []
    });
  } catch (err) {
    console.error("[AUTH] Signup error:", err);
    return res.status(500).json({ error: "Signup error." });
  }
});

// Login with Email (or Phone if provided) + Password
app.post("/api/auth/login", async (req, res) => {
  try {
    const rawId = String(req.body?.identifier || "").trim();
    const password = String(req.body?.password || "");
    const normalizedEmail = rawId.toLowerCase();
    const normalizedDigits = rawId.replace(/\D/g, "");

    const user = store.users.find(
      (u) =>
        String(u.email || "").toLowerCase() === normalizedEmail ||
        (normalizedDigits && u.phone && u.phone === normalizedDigits)
    );

    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: "Invalid email or password." });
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

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

(async () => {
  await initStore();
  app.listen(PORT, () => {
    console.log(`Live server listening on port ${PORT}`);
  });
})();
