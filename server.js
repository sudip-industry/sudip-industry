const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const admin = require("firebase-admin");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

const PORT = process.env.PORT || 10000;
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "sudip-industry";
const CASHFREE_ENV = String(process.env.CASHFREE_ENV || "PRODUCTION").toUpperCase();
const CASHFREE_BASE = CASHFREE_ENV === "SANDBOX" ? "https://sandbox.cashfree.com/pg" : "https://api.cashfree.com/pg";
const CASHFREE_API_VERSION = process.env.CASHFREE_API_VERSION || "2025-01-01";
const SITE_URL = process.env.SITE_URL || "https://sudip-industry.onrender.com";
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://sudip-industry.onrender.com";
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "sudippramanick66@gmail.com").toLowerCase();

// ===============================
// FIREBASE INITIALIZATION
// ===============================
function initFirebase() {
  if (admin.apps.length) return;
  const secretPath = process.env.GOOGLE_APPLICATION_CREDENTIALS ||
    (fs.existsSync("/etc/secrets/firebase-service-account.json") ? "/etc/secrets/firebase-service-account.json" : "");
  if (secretPath) {
    const serviceAccount = JSON.parse(fs.readFileSync(secretPath, "utf8"));
    admin.initializeApp({ credential: admin.credential.cert(serviceAccount), projectId: PROJECT_ID });
  } else {
    admin.initializeApp({ credential: admin.credential.applicationDefault(), projectId: PROJECT_ID });
  }
}
initFirebase();
const db = admin.firestore();

// ===============================
// CORS
// ===============================
const allowedOrigins = new Set([
  FRONTEND_ORIGIN,
  SITE_URL,
  "https://sudip-industry.github.io"
].filter(Boolean));
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && !allowedOrigins.has(origin)) return res.status(403).json({ error: "Origin not allowed" });
  if (origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// ===============================
// CASHFREE WEBHOOK (RAW BODY)
// ===============================
app.post("/api/payments/webhook", express.raw({ type: "application/json", limit: "1mb" }), async (req, res) => {
  try {
    const signature = req.get("x-webhook-signature") || "";
    const timestamp = req.get("x-webhook-timestamp") || "";
    const secret = process.env.CASHFREE_SECRET_KEY;
    if (!secret || !signature || !timestamp || !Buffer.isBuffer(req.body)) return res.status(400).send("Invalid webhook");
    const expected = crypto.createHmac("sha256", secret).update(timestamp + req.body.toString("utf8")).digest("base64");
    const a = Buffer.from(signature), b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).send("Invalid signature");
    const event = JSON.parse(req.body.toString("utf8"));
    const orderId = event?.data?.order?.order_id;
    const paymentStatus = event?.data?.payment?.cf_payment_status;
    if (orderId && paymentStatus === "SUCCESS") await confirmPaidOrder(orderId);
    return res.status(200).json({ received: true });
  } catch (err) {
    console.error("Webhook error:", err.message);
    return res.status(500).send("Webhook processing failed");
  }
});

app.use(express.json({ limit: "1mb" }));

// ===============================
// AUTHENTICATION
// ===============================
async function requireUser(req, res, next) {
  try {
    const match = (req.get("authorization") || "").match(/^Bearer (.+)$/i);
    if (!match) return res.status(401).json({ error: "Please sign in first." });
    req.user = await admin.auth().verifyIdToken(match[1]);
    next();
  } catch (_) {
    return res.status(401).json({ error: "Your sign-in session expired. Please sign in again." });
  }
}
async function requireAdmin(req, res, next) {
  try {
    if (!req.user || !req.user.uid) return res.status(403).json({ error: "Admin access required." });
    const snap = await db.collection("admins").doc(req.user.uid).get();
    if (!snap.exists || snap.data()?.active !== true) return res.status(403).json({ error: "Admin access is not active." });
    next();
  } catch (e) {
    console.error("Admin verification failed:", e.message);
    return res.status(403).json({ error: "Could not verify Admin access." });
  }
}

// ===============================
// ADMIN ACCESS + CUSTOMER REGISTRATION
// ===============================
app.get("/api/admins", requireUser, requireAdmin, async (_req, res) => {
  try {
    const snap = await db.collection("admins").get();
    const admins = snap.docs.map(d => ({
      uid: d.id,
      email: cleanText(d.data().email, 254),
      active: d.data().active === true,
      createdAt: d.data().createdAt || null
    }));
    return res.json({ admins });
  } catch (e) {
    console.error("List admins error:", e.message);
    return res.status(500).json({ error: "Could not load Admin accounts." });
  }
});

app.post("/api/admins", requireUser, requireAdmin, requirePrimaryAdmin, async (req, res) => {
  try {
    const email = cleanText(req.body?.email, 254).toLowerCase();
    if (!/^[a-z0-9._%+-]+@gmail\.com$/i.test(email)) {
      return res.status(400).json({ error: "Enter a valid Gmail address." });
    }
    let account;
    try {
      account = await admin.auth().getUserByEmail(email);
    } catch (_) {
      return res.status(404).json({ error: "This Gmail account must sign in to the website once before it can be added as Admin." });
    }
    const ref = db.collection("admins").doc(account.uid);
    const old = await ref.get();
    await ref.set({
      uid: account.uid,
      email,
      active: true,
      createdAt: old.exists ? (old.data().createdAt || new Date().toISOString()) : new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      createdByUid: req.user.uid,
      createdByEmail: cleanText(req.user.email || "", 254).toLowerCase()
    }, { merge: true });
    return res.status(201).json({ ok: true, email, message: "Admin access granted." });
  } catch (e) {
    console.error("Add Admin error:", e.message);
    return res.status(500).json({ error: "Could not add this Admin." });
  }
});

// ===============================
// ADMIN BY EMAIL (any active Admin can invite or revoke; the Primary Admin is protected)
// adminInvites and accountCreationHistory are written only by this server.
// ===============================
async function requirePrimaryAdmin(req, res, next) {
  if (String(req.user?.email || "").toLowerCase() !== ADMIN_EMAIL) {
    return res.status(403).json({ error: "Only the Primary Admin can do this." });
  }
  return next();
}

app.get("/api/admin-invites", requireUser, requireAdmin, async (req, res) => {
  try {
    const [inviteSnap, adminSnap] = await Promise.all([db.collection("adminInvites").get(), db.collection("admins").get()]);
    const list = new Map();
    inviteSnap.docs.forEach(d => {
      const x = d.data();
      list.set(d.id, { email: d.id, linkedUid: x.linkedUid || "", createdAt: x.createdAt || "", addedBy: x.invitedByEmail || "", revokedBy: x.revokedByEmail || "", status: x.active !== true ? "Revoked" : x.linkedUid ? "Active" : "Invited" });
    });
    for (const d of adminSnap.docs) {
      const x = d.data();
      let email = String(x.email || "").toLowerCase();
      if (!email) { try { email = String((await admin.auth().getUser(d.id)).email || "").toLowerCase(); } catch (_) {} }
      if (email === ADMIN_EMAIL) continue;
      const row = list.get(email);
      if (row && row.linkedUid === d.id) continue;
      if (x.active === true) list.set("uid:" + d.id, { email, linkedUid: d.id, createdAt: x.createdAt || "", addedBy: x.createdByEmail || "", status: "Added directly" });
    }
    const admins = [...list.values()].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
    return res.json({ primaryEmail: ADMIN_EMAIL, canManage: true, admins });
  } catch (e) {
    console.error("List admin invitations error:", e.message);
    return res.status(500).json({ error: "Could not load Admin invitations." });
  }
});

app.post("/api/admin-invites", requireUser, requireAdmin, async (req, res) => {
  try {
    const email = cleanText(req.body?.email, 160).toLowerCase();
    if (!/^[^\s@\/]+@[^\s@\/]+\.[^\s@\/]+$/.test(email)) return res.status(400).json({ error: "Enter a valid email address." });
    if (email === ADMIN_EMAIL) return res.status(400).json({ error: "The Primary Admin cannot be invited or changed." });
    const ref = db.collection("adminInvites").doc(email);
    const old = await ref.get();
    if (old.exists && old.data().active === true) return res.status(409).json({ error: "This email is already invited." });
    const time = new Date().toISOString();
    await ref.set({ email, active: true, linkedUid: "", createdAt: time, updatedAt: time, invitedByUid: req.user.uid, invitedByEmail: String(req.user.email || "").toLowerCase() });
    return res.status(201).json({ ok: true });
  } catch (e) {
    console.error("Invite Admin error:", e.message);
    return res.status(500).json({ error: "Could not save the invitation." });
  }
});

app.post("/api/admin-invites/revoke", requireUser, requireAdmin, async (req, res) => {
  try {
    const email = cleanText(req.body?.email, 160).toLowerCase();
    const uids = new Set();
    const givenUid = cleanText(req.body?.uid, 128);
    if (/^[A-Za-z0-9_-]+$/.test(givenUid)) uids.add(givenUid);
    if (email === ADMIN_EMAIL) return res.status(400).json({ error: "The Primary Admin cannot be removed." });
    const myEmail = String(req.user.email || "").toLowerCase();
    if (uids.has(req.user.uid) || (email && email === myEmail)) return res.status(400).json({ error: "You cannot remove your own Admin access." });
    const inviteRef = /^[^\s@\/]+@[^\s@\/]+$/.test(email) ? db.collection("adminInvites").doc(email) : null;
    const invite = inviteRef ? await inviteRef.get() : null;
    if (invite?.exists && invite.data().linkedUid) uids.add(invite.data().linkedUid);
    if (email) (await db.collection("admins").where("email", "==", email).get()).docs.forEach(d => uids.add(d.id));
    // Never touch the Primary Admin, whatever was sent.
    for (const id of [...uids]) {
      let owner = "";
      // If the account cannot be checked, stop instead of guessing (this protects the Primary Admin).
      try { owner = String((await admin.auth().getUser(id)).email || "").toLowerCase(); }
      catch (e) { if (e.code !== "auth/user-not-found") throw e; }
      const stored = String((await db.collection("admins").doc(id).get()).data()?.email || "").toLowerCase();
      if (owner === ADMIN_EMAIL || stored === ADMIN_EMAIL) return res.status(400).json({ error: "The Primary Admin cannot be removed." });
      if (id === req.user.uid) return res.status(400).json({ error: "You cannot remove your own Admin access." });
    }
    if (!invite?.exists && !uids.size) return res.status(404).json({ error: "Admin invitation not found." });
    const time = new Date().toISOString();
    const batch = db.batch();
    if (invite?.exists) batch.set(inviteRef, { active: false, revokedAt: time, revokedByEmail: myEmail, updatedAt: time }, { merge: true });
    for (const id of uids) {
      const ref = db.collection("admins").doc(id);
      if ((await ref.get()).exists) batch.set(ref, { active: false, revokedAt: time, revokedByEmail: myEmail, updatedAt: time }, { merge: true });
    }
    await batch.commit();
    return res.json({ ok: true });
  } catch (e) {
    console.error("Revoke Admin error:", e.message);
    return res.status(500).json({ error: "Could not revoke Admin access." });
  }
});

// Called after sign-in: links the UID of a verified, invited email and grants Admin access.
app.post("/api/admin-invites/claim", requireUser, async (req, res) => {
  try {
    const email = String(req.user.email || "").toLowerCase();
    if (!email || email === ADMIN_EMAIL || email.includes("/")) return res.json({ admin: false });
    const inviteRef = db.collection("adminInvites").doc(email);
    const adminRef = db.collection("admins").doc(req.user.uid);
    const result = await db.runTransaction(async tx => {
      const invite = await tx.get(inviteRef);
      const x = invite.exists ? invite.data() : null;
      if (!x || x.active !== true || (x.linkedUid && x.linkedUid !== req.user.uid)) return { admin: false };
      if (req.user.email_verified !== true) return { admin: false, needsVerification: true };
      const old = await tx.get(adminRef);
      const time = new Date().toISOString();
      tx.set(inviteRef, { linkedUid: req.user.uid, linkedAt: x.linkedAt || time, updatedAt: time }, { merge: true });
      tx.set(adminRef, { uid: req.user.uid, email, active: true, source: "adminInvite", createdAt: old.exists ? (old.data().createdAt || time) : time, updatedAt: time }, { merge: true });
      return { admin: true };
    });
    return res.json(result);
  } catch (e) {
    console.error("Claim Admin invitation error:", e.message);
    return res.status(500).json({ error: "Could not check the Admin invitation." });
  }
});

// ===============================
// ACCOUNT CREATION HISTORY (one record per account, document id = UID)
// ===============================
const isoTime = value => { const d = new Date(value || ""); return Number.isNaN(d.getTime()) ? "" : d.toISOString(); };

app.post("/api/account-history/record", requireUser, async (req, res) => {
  try {
    const account = await admin.auth().getUser(req.user.uid);
    const name = cleanText(req.body?.name, 80) || cleanText(account.displayName || "", 80);
    const phone = cleanText(req.body?.phone, 15) || cleanText(account.phoneNumber || "", 15);
    const ref = db.collection("accountCreationHistory").doc(req.user.uid);
    await db.runTransaction(async tx => {
      const old = await tx.get(ref);
      if (!old.exists) {
        // The date comes from Firebase Authentication, not from the browser.
        tx.set(ref, { uid: req.user.uid, name, phone, email: String(account.email || "").toLowerCase(), createdAt: isoTime(account.metadata?.creationTime) });
        return;
      }
      const fill = {};
      if (!old.data().name && name) fill.name = name;
      if (!old.data().phone && phone) fill.phone = phone;
      if (Object.keys(fill).length) tx.set(ref, fill, { merge: true });
    });
    return res.json({ ok: true });
  } catch (e) {
    console.error("Account history record error:", e.message);
    return res.status(500).json({ error: "Could not save account history." });
  }
});

app.get("/api/admin/account-history", requireUser, requireAdmin, async (_req, res) => {
  try {
    const [historySnap, ...sources] = await Promise.all(["accountCreationHistory", "customerRegistrations", "sisRegistrations", "employees"].map(c => db.collection(c).get()));
    const records = new Map(historySnap.docs.map(d => [d.id, d.data()]));
    const known = new Map();
    sources.forEach(snap => snap.docs.forEach(d => {
      const x = d.data(), k = known.get(d.id) || {};
      known.set(d.id, { name: k.name || x.name || x.fullName || "", phone: k.phone || x.phone || "" });
    }));
    // Add existing accounts from Firebase Authentication and fill blanks from saved registrations.
    const writes = [];
    let pageToken;
    do {
      const page = await admin.auth().listUsers(1000, pageToken);
      for (const u of page.users) {
        const old = records.get(u.uid), k = known.get(u.uid) || {};
        const name = old?.name || cleanText(u.displayName || k.name || "", 80);
        const phone = old?.phone || cleanText(u.phoneNumber || k.phone || "", 15);
        if (old && name === (old.name || "") && phone === (old.phone || "")) continue;
        const record = old ? { ...old, name, phone } : { uid: u.uid, name, phone, email: String(u.email || "").toLowerCase(), createdAt: isoTime(u.metadata?.creationTime) };
        records.set(u.uid, record);
        writes.push([u.uid, record]);
      }
      pageToken = page.pageToken;
    } while (pageToken);
    for (let i = 0; i < writes.length; i += 400) {
      const batch = db.batch();
      writes.slice(i, i + 400).forEach(([id, record]) => batch.set(db.collection("accountCreationHistory").doc(id), record, { merge: true }));
      await batch.commit();
    }
    const accounts = [...records.entries()].map(([uid, x]) => ({ uid, name: x.name || "", phone: x.phone || "", email: x.email || "", createdAt: x.createdAt || "" }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return res.json({ accounts });
  } catch (e) {
    console.error("Account history list error:", e.message);
    return res.status(500).json({ error: "Could not load account history." });
  }
});

app.post("/api/customer-registration", requireUser, async (req, res) => {
  try {
    const name = cleanText(req.body?.name, 80);
    const phone = cleanText(req.body?.phone, 10);
    if (name.length < 2 || !validPhone(phone)) {
      return res.status(400).json({ error: "Enter your name and a valid 10-digit Indian mobile number." });
    }
    const ref = db.collection("customerRegistrations").doc(req.user.uid);
    const old = await ref.get();
    const createdAt = old.exists
      ? (old.data().createdAt || new Date().toISOString())
      : (req.user.auth_time ? new Date(req.user.auth_time * 1000).toISOString() : new Date().toISOString());
    await ref.set({
      uid: req.user.uid,
      email: cleanText(req.user.email || "", 254).toLowerCase(),
      name,
      phone,
      createdAt,
      updatedAt: new Date().toISOString()
    }, { merge: true });
    return res.json({ ok: true, name, phone, createdAt });
  } catch (e) {
    console.error("Customer registration error:", e.message);
    return res.status(500).json({ error: "Could not save customer details." });
  }
});

app.get("/api/admin/customer-registrations", requireUser, requireAdmin, async (_req, res) => {
  try {
    const snap = await db.collection("customerRegistrations").orderBy("createdAt", "desc").limit(2000).get();
    const customers = snap.docs.map(d => {
      const x = d.data();
      return { uid: d.id, name: cleanText(x.name, 80), phone: cleanText(x.phone, 10), email: cleanText(x.email, 254), createdAt: x.createdAt || null };
    });
    return res.json({ customers });
  } catch (e) {
    console.error("List customer registrations error:", e.message);
    return res.status(500).json({ error: "Could not load customer registrations." });
  }
});

// ===============================
// MEESHO PRODUCT IMPORT PREVIEW
// Best-effort public metadata only. No login, scraping bypass or protection evasion.
// ===============================
function decodeHtml(value) {
  return String(value || "")
    .replace(/&amp;/gi, "&").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n) || 0))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16) || 0));
}
function metaValue(html, keys) {
  for (const key of keys) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const patterns = [
      new RegExp(`<meta\\b[^>]*(?:property|name)\\s*=\\s*["']${escaped}["'][^>]*content\\s*=\\s*["']([^"']*)["'][^>]*>`, "i"),
      new RegExp(`<meta\\b[^>]*content\\s*=\\s*["']([^"']*)["'][^>]*(?:property|name)\\s*=\\s*["']${escaped}["'][^>]*>`, "i")
    ];
    for (const re of patterns) { const m = html.match(re); if (m) return decodeHtml(m[1]); }
  }
  return "";
}
function meeshoPriceFromHtml(html) {
  const candidates = [
    metaValue(html, ["product:price:amount", "og:price:amount", "twitter:label1"]),
    (html.match(/"price"\s*:\s*"?([0-9]+(?:\.[0-9]{1,2})?)"?/i) || [])[1],
    (html.match(/₹\s*([0-9,]+(?:\.[0-9]{1,2})?)/) || [])[1]
  ];
  for (const value of candidates) {
    const n = Number(String(value || "").replace(/,/g, "").replace(/[^\d.]/g, ""));
    if (Number.isFinite(n) && n > 0 && n <= 10000000) return n;
  }
  return null;
}
app.post("/api/products/import-preview", requireUser, requireAdmin, async (req, res) => {
  try {
    let target;
    try { target = new URL(String(req.body?.url || "")); } catch (_) { return res.status(400).json({ error: "Enter a valid Meesho product link." }); }

    const allowedHost = host => {
      const h = String(host || "").toLowerCase();
      return h === "meesho.com" || h.endsWith(".meesho.com");
    };

    if (target.protocol !== "https:" || !allowedHost(target.hostname) || target.username || target.password) {
      return res.status(400).json({ error: "Only an HTTPS Meesho product link is allowed." });
    }

    let response = null;
    let currentUrl = target.href;

    try {
      for (let hop = 0; hop <= 6; hop++) {
        const current = new URL(currentUrl);

        if (current.protocol !== "https:" || !allowedHost(current.hostname) || current.username || current.password) {
          return res.status(422).json({
            extracted: false,
            message: "Meesho redirect could not be safely followed. Enter product details manually."
          });
        }

        response = await fetch(current.href, {
          method: "GET",
          redirect: "manual",
          signal: AbortSignal.timeout(9000),
          headers: {
            "User-Agent": "Mozilla/5.0 (compatible; SUDIPINDUSTRY-ProductPreview/1.0)",
            "Accept": "text/html,application/xhtml+xml"
          }
        });

        if ([301, 302, 303, 307, 308].includes(response.status)) {
          if (hop === 6) {
            return res.status(422).json({
              extracted: false,
              message: "Meesho redirect limit reached. Enter product details manually."
            });
          }

          const location = response.headers.get("location");
          if (!location) {
            return res.status(422).json({
              extracted: false,
              message: "Meesho redirect could not be safely followed. Enter product details manually."
            });
          }

          const next = new URL(location, current);
          if (next.protocol !== "https:" || !allowedHost(next.hostname) || next.username || next.password) {
            return res.status(422).json({
              extracted: false,
              message: "Meesho redirect could not be safely followed. Enter product details manually."
            });
          }

          currentUrl = next.href;
          continue;
        }

        break;
      }
    } catch (e) {
      return res.status(422).json({
        extracted: false,
        message: "Meesho তথ্য এখন পাওয়া যাচ্ছে না। Product name, price ও ছবি হাতে দিন।"
      });
    }

    if (!response || !response.ok || !String(response.headers.get("content-type") || "").includes("text/html")) {
      return res.status(422).json({ extracted: false, message: "Meesho product details পাওয়া যায়নি। হাতে পূরণ করুন।" });
    }

    const reader = response.body.getReader(), chunks = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 1800000) {
        await reader.cancel();
        return res.status(422).json({ extracted: false, message: "Product page খুব বড়। তথ্য হাতে পূরণ করুন।" });
      }
      chunks.push(Buffer.from(value));
    }

    const html = Buffer.concat(chunks).toString("utf8");
    const name = cleanText(decodeHtml(metaValue(html, ["og:title", "twitter:title"])).replace(/\s*[|–-]\s*Meesho.*$/i, ""), 120);
    const description = cleanText(metaValue(html, ["og:description", "description", "twitter:description"]), 1000);
    const price = meeshoPriceFromHtml(html);

    return res.json({
      extracted: !!(name || price || description),
      name,
      description,
      price,
      message: name || price || description
        ? "Available product details extracted. Please verify before publishing."
        : "Meesho page did not expose public product details. Enter them manually."
    });
  } catch (e) {
    console.error("Meesho preview error:", e.message);
    return res.status(500).json({ extracted: false, message: "Could not preview this product. Enter product details manually." });
  }
});

// ===============================
// APPROVED MEESHO PRODUCT UPLOAD
// Saves the product only after the Admin explicitly approves it in the frontend.
// ===============================
app.post("/api/products/import-upload", requireUser, requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    const name = cleanText(b.name, 120);
    const cat = cleanText(b.cat, 80);
    const desc = cleanText(b.desc, 2000);
    const cost = Number(b.cost);
    const margin = Number(b.margin);
    const price = Number(b.price);
    const image = b.image;
    const thumb = b.thumb;

    if (name.length < 2 || cat.length < 1 ||
        !Number.isFinite(cost) || cost <= 0 || cost > 10000000 ||
        !Number.isFinite(margin) || margin < 0 || margin > 10000000 ||
        !Number.isFinite(price) || price <= 0 || price > 20000000 ||
        Math.abs(price - (cost + margin)) > 0.02) {
      return res.status(400).json({ error: "Check product name, category, cost, profit and selling price." });
    }

    if (typeof image !== "string" || image.length > 140000 ||
        !/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(image) ||
        typeof thumb !== "string" || thumb.length > 28000 ||
        !/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(thumb)) {
      return res.status(400).json({ error: "Upload a valid compressed JPEG product photo and thumbnail." });
    }

    let sourceUrl = "";
    if (b.sourceUrl) {
      try {
        const source = new URL(String(b.sourceUrl));
        if (source.protocol !== "https:" || !/(^|\.)meesho\.com$/i.test(source.hostname) || source.username || source.password) {
          return res.status(400).json({ error: "Only a valid HTTPS Meesho product link is allowed." });
        }
        sourceUrl = source.href.slice(0, 2000);
      } catch (_) {
        return res.status(400).json({ error: "Enter a valid Meesho product link." });
      }
    }

    const id = "P" + Date.now().toString(36) + crypto.randomBytes(4).toString("hex");
    const now = new Date().toISOString();
    const productRef = db.collection("products").doc(id);
    const imagesRef = db.collection("productImages").doc(id);
    const batch = db.batch();

    batch.create(imagesRef, { images: [image] });
    batch.create(productRef, {
      id, name, cat,
      price: Math.round(price * 100) / 100,
      mrp: Math.round(price * 100) / 100,
      stock: 10,
      pop: 50,
      icon: "📦",
      hue: 220,
      desc,
      opts: [],
      active: true,
      sample: false,
      imgCount: 1,
      thumb,
      source: "Meesho",
      sourceUrl,
      meeshoCost: Math.round(cost * 100) / 100,
      resellerProfit: Math.round(margin * 100) / 100,
      createdAt: now
    });

    await batch.commit();
    return res.status(201).json({ ok: true, id, message: "Product uploaded successfully." });
  } catch (e) {
    console.error("Meesho product upload error:", e.message);
    return res.status(500).json({ error: "Could not upload this product. Please try again." });
  }
});

// ===============================
// CASHFREE HELPERS
// ===============================
function cashfreeHeaders() {
  const appId = process.env.CASHFREE_APP_ID, secret = process.env.CASHFREE_SECRET_KEY;
  if (!appId || !secret) throw new Error("Cashfree credentials are not configured on the server.");
  return { "Content-Type": "application/json", "x-client-id": appId, "x-client-secret": secret, "x-api-version": CASHFREE_API_VERSION };
}
async function cashfreeRequest(pathname, options = {}) {
  const response = await fetch(CASHFREE_BASE + pathname, { ...options, headers: { ...cashfreeHeaders(), ...(options.headers || {}) } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    console.error("Cashfree API error:", response.status, JSON.stringify(body).slice(0, 1200));
    throw new Error("Cashfree could not process the payment request.");
  }
  return body;
}
function cleanText(v, max) { return typeof v === "string" ? v.trim().slice(0, max) : ""; }
function validPhone(v) { return /^[6-9][0-9]{9}$/.test(v); }
function makeOrderId() { return "SI" + crypto.randomBytes(16).toString("hex").toUpperCase(); }

// ===============================
// MEMBER MANAGEMENT SECURITY
// Aadhaar/PAN are encrypted and stored only in memberPrivate.
// Set MEMBER_ENCRYPTION_KEY to exactly 64 hexadecimal characters (32 bytes).
// ===============================
function memberEncryptionKey() {
  const raw = String(process.env.MEMBER_ENCRYPTION_KEY || "").trim();
  if (!/^[a-fA-F0-9]{64}$/.test(raw)) throw new Error("MEMBER_ENCRYPTION_KEY is not configured correctly (use 64 hex characters). ");
  return Buffer.from(raw, "hex");
}
function encryptMemberValue(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", memberEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);
  return { iv: iv.toString("base64"), data: encrypted.toString("base64"), tag: cipher.getAuthTag().toString("base64") };
}
function decryptMemberValue(value) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", memberEncryptionKey(), Buffer.from(value.iv, "base64"));
  decipher.setAuthTag(Buffer.from(value.tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(value.data, "base64")), decipher.final()]).toString("utf8");
}
function maskAadhaar(value) { return "XXXX-XXXX-" + String(value).slice(-4); }
function maskPan(value) { return String(value).slice(0, 2) + "*****" + String(value).slice(-2); }
function validMemberPhoto(photo) {
  return typeof photo === "string" && photo.length <= 140000 && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(photo);
}
function memberPublicData(x) {
  return {
    id: x.id, fullName: x.fullName, role: x.role, dob: x.dob,
    email: x.email, mobile: x.mobile, address: x.address, photo: x.photo || "",
    status: x.status, siin: x.siin || "", createdAt: x.createdAt || null,
    approvedAt: x.approvedAt || null, rejectionReason: x.rejectionReason || ""
  };
}

const staffCollection = role => role === "Manager" ? "managers" : role === CARE_ROLE ? "careExecutives" : "employeesByEmail";

// Admin creates a member. Sensitive values never enter the public member document.
app.post("/api/members", requireUser, requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    const fullName = cleanText(b.fullName, 100);
    const role = cleanText(b.role, 40);
    const dob = cleanText(b.dob, 10);
    const aadhaar = cleanText(b.aadhaar, 12);
    const pan = cleanText(b.pan, 10).toUpperCase();
    const email = cleanText(b.email, 254).toLowerCase();
    const mobile = cleanText(b.mobile, 10);
    const address = cleanText(b.address, 500);
    const photo = b.photo || "";

    if (fullName.length < 2 || !["Manager", "Employee", CARE_ROLE].includes(role) || !/^\d{4}-\d{2}-\d{2}$/.test(dob) ||
        !/^\d{12}$/.test(aadhaar) || (pan && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !validPhone(mobile) || address.length < 5 || address.length > 500 || !validMemberPhoto(photo)) {
      return res.status(400).json({ error: "Check all fields. Aadhaar must be 12 digits, PAN (if entered) must be valid, mobile must be a 10-digit Indian number and photo must be a compressed JPEG." });
    }

    const existing = await db.collection("members").where("email", "==", email).limit(1).get();
    if (!existing.empty) return res.status(409).json({ error: "A member record already exists for this email." });

    const privateData = {
      aadhaar: encryptMemberValue(aadhaar),
      pan: pan ? encryptMemberValue(pan) : null,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    };
    const id = crypto.randomUUID();
    const publicData = {
      fullName, role, dob, email, mobile, address, photo,
      status: "Pending", siin: "", rejectionReason: "",
      createdBy: req.user.uid, createdAt: admin.firestore.FieldValue.serverTimestamp()
    };
    const batch = db.batch();
    batch.create(db.collection("members").doc(id), publicData);
    batch.create(db.collection("memberPrivate").doc(id), privateData);
    await batch.commit();

    return res.status(201).json({ id, status: "Pending", message: "Member added successfully." });
  } catch (e) {
    console.error("Create member error:", e.message);
    return res.status(500).json({ error: e.message.includes("MEMBER_ENCRYPTION_KEY") ? e.message : "Could not create member. Please try again." });
  }
});

// Admin list: only masked Aadhaar/PAN are returned.
app.get("/api/members", requireUser, requireAdmin, async (_req, res) => {
  try {
    const [snap, counterSnap] = await Promise.all([
      db.collection("members").orderBy("createdAt", "desc").limit(300).get(),
      db.collection("memberCounters").doc("siin").get()
    ]);

    const rows = await Promise.all(snap.docs.map(async d => {
      const x = { id: d.id, ...d.data() };
      let aadhaarMasked = "Not available", panMasked = "Not available";
      try {
        const p = await db.collection("memberPrivate").doc(d.id).get();
        if (p.exists) {
          const v = p.data();
          aadhaarMasked = maskAadhaar(decryptMemberValue(v.aadhaar));
          panMasked = v.pan ? maskPan(decryptMemberValue(v.pan)) : "Not provided";
        }
      } catch (e) {
        console.error("Private member data mask failed:", e.message);
      }
      const publicRow = memberPublicData(x);
      delete publicRow.photo;
      return { ...publicRow, aadhaarMasked, panMasked };
    }));

    const lastAssigned = counterSnap.exists ? Number(counterSnap.data().lastAssigned || 100000) : 100000;
    return res.json({ members: rows, nextSiin: String(lastAssigned + 1).padStart(6, "0") });
  } catch (e) {
    console.error("List members error:", e.message);
    return res.status(500).json({ error: "Could not load member records." });
  }
});

// Admin approves and assigns the SIIN manually. Registry + member update are atomic.
app.post("/api/members/:id/approve", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80);
    const siin = cleanText(req.body?.siin, 6);
    if (!/^[0-9]{6}$/.test(siin) || Number(siin) < 100001) return res.status(400).json({ error: "SIIN must be a 6-digit number starting from 100001." });

    const memberRef = db.collection("members").doc(id);
    const registryRef = db.collection("siinRegistry").doc(siin);
    const counterRef = db.collection("memberCounters").doc("siin");

    await db.runTransaction(async tx => {
      const [memberSnap, registrySnap, counterSnap] = await Promise.all([
        tx.get(memberRef), tx.get(registryRef), tx.get(counterRef)
      ]);
      if (!memberSnap.exists) throw new Error("MEMBER_NOT_FOUND");
      const m = memberSnap.data();
      if (m.status !== "Pending") throw new Error("MEMBER_ALREADY_REVIEWED");
      if (registrySnap.exists) throw new Error("SIIN_ALREADY_USED");

      const lastAssigned = counterSnap.exists ? Number(counterSnap.data().lastAssigned || 100000) : 100000;
      const expectedSiin = String(lastAssigned + 1).padStart(6, "0");
      if (siin !== expectedSiin) throw new Error("SIIN_NOT_NEXT:" + expectedSiin);

      const staffRef = db.collection(staffCollection(m.role)).doc(m.email);
      const staffSnap = await tx.get(staffRef);
      const old = staffSnap.exists ? staffSnap.data() : {};

      tx.create(registryRef, {
        memberId: id, email: m.email, role: m.role,
        assignedAt: admin.firestore.FieldValue.serverTimestamp(),
        assignedBy: req.user.uid
      });
      tx.set(counterRef, { lastAssigned: Number(siin), updatedAt: admin.firestore.FieldValue.serverTimestamp() });
      tx.update(memberRef, {
        status: "Approved", siin, rejectionReason: "",
        approvedAt: admin.firestore.FieldValue.serverTimestamp(),
        approvedBy: req.user.uid
      });

      if (m.role === CARE_ROLE) {
        tx.set(staffRef, {
          ...old, email: m.email, name: m.fullName, phone: m.mobile,
          active: true, trusted: false, linkedUid: old.linkedUid || "",
          memberId: id, createdAt: old.createdAt || new Date().toISOString()
        });
      } else if (m.role === "Manager") {
        tx.set(staffRef, {
          ...old, email: m.email, name: m.fullName, active: true,
          linkedUid: old.linkedUid || "", memberId: id,
          createdAt: old.createdAt || new Date().toISOString()
        });
      } else {
        tx.set(staffRef, {
          ...old, email: m.email, name: m.fullName, phone: m.mobile,
          status: "Active", linkedUid: old.linkedUid || "",
          memberId: id, createdAt: old.createdAt || new Date().toISOString()
        });
      }
    });

    return res.json({ ok: true, siin, message: "Member approved and SIIN assigned." });
  } catch (e) {
    const nextMatch = String(e.message || "").match(/^SIIN_NOT_NEXT:(\d{6})$/);
    const msg = e.message === "SIIN_ALREADY_USED" ? "This SIIN is already assigned. Enter another unique number." :
      nextMatch ? "The next sequential SIIN must be " + nextMatch[1] + "." :
      e.message === "MEMBER_NOT_FOUND" ? "Member not found." :
      e.message === "MEMBER_ALREADY_REVIEWED" ? "This member has already been reviewed." :
      "Could not approve this member.";

    if (!["SIIN_ALREADY_USED", "MEMBER_NOT_FOUND", "MEMBER_ALREADY_REVIEWED"].includes(e.message) && !nextMatch) {
      console.error("Approve member error:", e.message);
    }

    return res.status(e.message === "SIIN_ALREADY_USED" || nextMatch ? 409 :
      e.message === "MEMBER_NOT_FOUND" ? 404 : 400).json({ error: msg });
  }
});

app.post("/api/members/:id/reject", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80), reason = cleanText(req.body?.reason, 500);
    const ref = db.collection("members").doc(id);
    const snap = await ref.get();
    if (!snap.exists) return res.status(404).json({ error: "Member not found." });
    if (snap.data().status !== "Pending") return res.status(400).json({ error: "This member has already been reviewed." });

    await ref.update({
      status: "Rejected", rejectionReason: reason,
      rejectedAt: admin.firestore.FieldValue.serverTimestamp(),
      rejectedBy: req.user.uid
    });
    return res.json({ ok: true, message: "Member rejected." });
  } catch (e) {
    console.error("Reject member error:", e.message);
    return res.status(500).json({ error: "Could not reject member." });
  }
});

for (const [action, from, to] of [["deactivate", "Approved", "Deactivated"], ["reactivate", "Deactivated", "Approved"]]) {
  app.post("/api/members/:id/" + action, requireUser, requireAdmin, async (req, res) => {
    try {
      const memberRef = db.collection("members").doc(cleanText(req.params.id, 80));
      const active = to === "Approved";

      await db.runTransaction(async tx => {
        const memberSnap = await tx.get(memberRef);
        if (!memberSnap.exists) throw new Error("MEMBER_NOT_FOUND");
        const m = memberSnap.data();
        if (m.status !== from) throw new Error("WRONG_STATUS");

        const isManagerRole = m.role === "Manager";
        const staffRef = db.collection(staffCollection(m.role)).doc(m.email);
        const usesActive = isManagerRole || m.role === CARE_ROLE;
        const profiles = usesActive ? null : await tx.get(db.collection("employees").where("email", "==", m.email));
        const stamp = new Date().toISOString();
        const change = usesActive ? { active } : { status: active ? "Active" : "Inactive" };

        tx.update(memberRef, {
          status: to,
          [action + "dAt"]: admin.firestore.FieldValue.serverTimestamp(),
          [action + "dBy"]: req.user.uid
        });
        tx.set(staffRef, { ...change, email: m.email, updatedAt: stamp }, { merge: true });
        if (profiles) profiles.docs.forEach(d => tx.update(d.ref, { ...change, updatedAt: stamp }));
      });

      return res.json({ ok: true, status: to });
    } catch (e) {
      if (e.message === "MEMBER_NOT_FOUND") return res.status(404).json({ error: "Member not found." });
      if (e.message === "WRONG_STATUS") return res.status(400).json({ error: "Only an " + from + " member can be " + action + "d. Reload the list." });
      console.error("Member " + action + " error:", e.message);
      return res.status(500).json({ error: "Could not " + action + " this member." });
    }
  });
}

app.get("/api/members/me/card", requireUser, async (req, res) => {
  try {
    if (!req.user.email_verified) return res.status(403).json({ error: "Please verify your email first. Sign in with Google using the same email." });
    const email = String(req.user.email || "").toLowerCase();
    if (!email) return res.status(404).json({ error: "No approved member ID card was found." });

    const snap = await db.collection("members").where("email", "==", email).where("status", "==", "Approved").limit(1).get();
    if (snap.empty) return res.status(404).json({ error: "No approved member ID card was found for this account." });

    const doc = snap.docs[0], ref = doc.ref;
    await db.runTransaction(async tx => {
      const fresh = await tx.get(ref);
      const linkedUid = fresh.data()?.linkedUid || "";
      if (linkedUid && linkedUid !== req.user.uid) throw new Error("MEMBER_LINKED_TO_OTHER_ACCOUNT");
      if (!linkedUid) tx.update(ref, { linkedUid: req.user.uid, linkedAt: admin.firestore.FieldValue.serverTimestamp() });
    });

    const x = { id: doc.id, ...doc.data() };
    return res.json({ member: memberPublicData(x) });
  } catch (e) {
    if (e.message === "MEMBER_LINKED_TO_OTHER_ACCOUNT") return res.status(403).json({ error: "This member record is linked to another account." });
    console.error("Member card fetch error:", e.message);
    return res.status(500).json({ error: "Could not load your ID card." });
  }
});

app.get("/api/members/:id/card", requireUser, requireAdmin, async (req, res) => {
  try {
    const snap = await db.collection("members").doc(cleanText(req.params.id, 80)).get();
    if (!snap.exists || snap.data().status !== "Approved") return res.status(404).json({ error: "Approved member card not found." });
    return res.json({ member: memberPublicData({ id: snap.id, ...snap.data() }) });
  } catch (e) {
    console.error("Admin card fetch error:", e.message);
    return res.status(500).json({ error: "Could not load this ID card." });
  }
});

// ===============================
// CUSTOMER CARE EXECUTIVE: CALL TASKS
// ===============================
const CARE_ROLE = "Customer Care Executive";
const CARE_OUTCOMES = ["Customer Confirmed", "Customer Rejected", "Call Not Received", "Other"];
const REC_MAX = 6 * 1024 * 1024, REC_CHUNK = 900 * 1024, REC_DAYS = 90;
const careFail = (status, message) => Object.assign(new Error(message), { status });
const careRoute = fn => async (req, res) => {
  try { await fn(req, res); }
  catch (e) {
    if (!e.status) console.error("Customer care error:", e.message);
    res.status(e.status || 500).json({ error: e.status ? e.message : "Customer care request failed. Please try again." });
  }
};
async function careExecutive(req) {
  const email = String(req.user.email || "").toLowerCase();
  if (!email || !req.user.email_verified) return null;
  const ref = db.collection("careExecutives").doc(email), snap = await ref.get();
  if (!snap.exists || snap.data().active !== true) return null;
  const x = snap.data();
  if (x.linkedUid && x.linkedUid !== req.user.uid) return null;
  if (!x.linkedUid) await ref.update({ linkedUid: req.user.uid });
  return { email, name: x.name || "", trusted: x.trusted === true };
}
const requireCare = fn => careRoute(async (req, res) => {
  const me = await careExecutive(req);
  if (!me) throw careFail(403, "This page is only for an active Customer Care Executive. Sign in with Google using your member email.");
  await fn(req, res, me);
});
async function ownTask(tx, ref, me) {
  const snap = await tx.get(ref);
  if (!snap.exists || snap.data().execEmail !== me.email) throw careFail(404, "Task not found.");
  if (!["Open", "Returned"].includes(snap.data().status)) throw careFail(409, "This task was already submitted.");
  return snap.data();
}
async function prepareOrderChange(tx, task, outcome, byUid) {
  if (!task.orderId || !["Customer Confirmed", "Customer Rejected"].includes(outcome)) return () => {};
  const ref = db.collection("orders").doc(task.orderId), snap = await tx.get(ref);
  if (!snap.exists) throw careFail(409, "The order no longer exists.");
  const o = snap.data(), at = new Date().toISOString();
  if (o.status !== "New") throw careFail(409, "This order is already " + o.status + ".");

  const history = status => [...(Array.isArray(o.statusHistory) ? o.statusHistory : []), { status, at }].slice(-30);
  if (outcome === "Customer Rejected") {
    const u = { status: "Cancelled", remarks: "Cancelled after confirmation call.", statusHistory: history("Cancelled") };
    if (o.paymentStatus === "Verified") Object.assign(u, { refundAmountDue: Number(o.total) || 0, refundStatus: "Pending" });
    return () => tx.update(ref, u);
  }

  if (["Online QR", "Cashfree"].includes(o.payment) && o.paymentStatus !== "Verified") {
    throw careFail(409, "Payment is not verified, so this order cannot be confirmed.");
  }

  const wanted = new Map();
  if (!o.stockAdjusted) {
    for (const i of o.items || []) wanted.set(String(i.id), (wanted.get(String(i.id)) || 0) + Number(i.qty || 0));
  }

  const products = [];
  for (const [id, qty] of wanted) {
    const p = await tx.get(db.collection("products").doc(id));
    if (p.exists && !p.data().sample) products.push({ ref: p.ref, stock: Math.max(0, (Number(p.data().stock) || 0) - qty) });
  }

  return () => {
    products.forEach(p => tx.update(p.ref, { stock: p.stock }));
    tx.update(ref, {
      status: "Confirmed", remarks: "", stockAdjusted: true,
      cancellationCharge: task.cancellationCharge, returnCharge: task.returnCharge,
      chargesSetAt: at, chargesSetBy: byUid, statusHistory: history("Confirmed")
    });
  };
}

app.get("/api/care/me", requireUser, careRoute(async (req, res) => {
  const me = await careExecutive(req);
  res.json({ isCare: !!me });
}));
app.get("/api/care/admin", requireUser, requireAdmin, careRoute(async (_req, res) => {
  const old = await db.collection("callRecordings").where("uploadedAtMs", "<", Date.now() - REC_DAYS * 86400000).limit(20).get();
  for (const d of old.docs) {
    const chunks = await d.ref.collection("chunks").get();
    for (const c of chunks.docs) await c.ref.delete();
    await d.ref.delete();
    const taskRef = db.collection("careTasks").doc(d.data().taskId), t = await taskRef.get();
    if (t.exists && t.data().recordingId === d.id) await taskRef.update({ hasRecording: false, recordingExpired: true });
  }

  const [execs, tasks] = await Promise.all([
    db.collection("careExecutives").get(),
    db.collection("careTasks").orderBy("createdAtMs", "desc").limit(300).get()
  ]);

  res.json({
    executives: execs.docs.map(d => ({
      email: d.id, name: d.data().name || "",
      active: d.data().active === true, trusted: d.data().trusted === true
    })),
    tasks: tasks.docs.map(d => ({ id: d.id, ...d.data() }))
  });
}));
app.post("/api/care/trust", requireUser, requireAdmin, careRoute(async (req, res) => {
  const ref = db.collection("careExecutives").doc(cleanText(req.body?.email, 254).toLowerCase() || "-");
  if (!(await ref.get()).exists) throw careFail(404, "Executive not found.");
  await ref.update({ trusted: req.body.trusted === true, trustedChangedAt: new Date().toISOString() });
  res.json({ ok: true });
}));
app.post("/api/care/assign", requireUser, requireAdmin, careRoute(async (req, res) => {
  const b = req.body || {}, email = cleanText(b.email, 254).toLowerCase();
  const exec = await db.collection("careExecutives").doc(email || "-").get();
  if (!exec.exists || exec.data().active !== true) throw careFail(400, "Choose an active executive.");

  const base = {
    execEmail: email, execName: exec.data().name || "",
    status: "Open", outcome: "", remarks: "", adminNote: "",
    hasRecording: false, createdBy: req.user.uid
  };

  if (Array.isArray(b.orderIds)) {
    const cc = Number(b.cancellationCharge), rc = Number(b.returnCharge);
    if (b.orderIds.length < 1 || b.orderIds.length > 50) throw careFail(400, "Choose 1 to 50 orders.");
    if ([b.cancellationCharge, b.returnCharge].some(v => v === "" || v === null || v === undefined) ||
        !(cc >= 0 && cc <= 100000 && rc >= 0 && rc <= 100000)) {
      throw careFail(400, "Enter Cancellation and Return Charges (0 if none).");
    }

    let assigned = 0;
    for (const raw of b.orderIds) {
      const orderId = cleanText(raw, 60);
      if (!/^[A-Za-z0-9_-]+$/.test(orderId)) continue;

      const done = await db.runTransaction(async tx => {
        const lockRef = db.collection("careOrderLocks").doc(orderId);
        const [order, lock] = await Promise.all([
          tx.get(db.collection("orders").doc(orderId)),
          tx.get(lockRef)
        ]);

        if (!order.exists || order.data().status !== "New") return false;
        if (lock.exists) {
          const prev = await tx.get(db.collection("careTasks").doc(lock.data().taskId));
          if (prev.exists && prev.data().status !== "Completed") return false;
        }

        const o = order.data(), id = crypto.randomUUID();
        tx.set(db.collection("careTasks").doc(id), {
          ...base, type: "order", orderId,
          purpose: "Order confirmation",
          customerName: cleanText(o.name, 80),
          customerPhone: cleanText(o.phone, 10),
          customerAddress: cleanText(o.address, 300) + ", PIN " + cleanText(o.pin, 6),
          items: (o.items || []).map(i =>
            cleanText(i.name || i.id, 120) +
            (i.size ? " (" + cleanText(i.size, 30) + ")" : "") +
            " × " + Number(i.qty)
          ).join(", ").slice(0, 1000),
          total: Number(o.total) || 0,
          payment: cleanText(o.payment, 40),
          cancellationCharge: cc,
          returnCharge: rc,
          createdAtMs: Date.now()
        });
        tx.set(lockRef, { taskId: id });
        return true;
      });

      if (done) assigned++;
    }
    return res.json({ ok: true, assigned });
  }

  const purpose = cleanText(b.purpose, 500);
  const customerName = cleanText(b.customerName, 80);
  const customerPhone = cleanText(b.customerPhone, 10);
  if (purpose.length < 3 || !validPhone(customerPhone)) throw careFail(400, "Enter the call purpose and a 10-digit mobile number.");

  await db.collection("careTasks").doc(crypto.randomUUID()).set({
    ...base, type: "custom", orderId: "", purpose,
    customerName, customerPhone, createdAtMs: Date.now()
  });
  res.json({ ok: true, assigned: 1 });
}));
app.get("/api/care/tasks", requireUser, requireCare(async (_req, res, me) => {
  const snap = await db.collection("careTasks").where("execEmail", "==", me.email).get();
  const tasks = snap.docs.map(d => ({ id: d.id, ...d.data() }))
    .sort((a, b) => b.createdAtMs - a.createdAtMs)
    .slice(0, 200)
    .map(t => ["Open", "Returned"].includes(t.status)
      ? t
      : { id: t.id, purpose: t.purpose, orderId: t.orderId, status: t.status, outcome: t.outcome });
  res.json({ trusted: me.trusted, tasks });
}));
app.post("/api/care/tasks/:id/recording", requireUser, express.raw({ type: "application/octet-stream", limit: REC_MAX }), requireCare(async (req, res, me) => {
  const id = cleanText(req.params.id, 80), data = req.body, type = cleanText(req.query.type, 60).toLowerCase();
  if (!/^(audio\/[a-z0-9.+-]+|video\/(mp4|3gpp))$/.test(type)) throw careFail(400, "Choose an audio recording file.");
  if (!Buffer.isBuffer(data) || data.length < 100 || data.length > REC_MAX) throw careFail(400, "The recording must be smaller than 6 MB.");

  const taskRef = db.collection("careTasks").doc(id);
  await db.runTransaction(async tx => { await ownTask(tx, taskRef, me); });

  const recId = id + "_" + Date.now();
  const rec = db.collection("callRecordings").doc(recId);
  const chunks = Math.ceil(data.length / REC_CHUNK);

  await rec.set({ taskId: id, type, size: data.length, chunks, uploadedBy: me.email, uploadedAtMs: Date.now() });
  for (let i = 0; i < chunks; i++) {
    await rec.collection("chunks").doc(String(i)).set({ data: data.subarray(i * REC_CHUNK, (i + 1) * REC_CHUNK) });
  }

  await db.runTransaction(async tx => {
    await ownTask(tx, taskRef, me);
    tx.update(taskRef, { hasRecording: true, recordingId: recId, recordingExpired: false });
  });

  res.json({ ok: true });
}));
app.post("/api/care/tasks/:id/result", requireUser, requireCare(async (req, res, me) => {
  const outcome = cleanText(req.body?.outcome, 40), remarks = cleanText(req.body?.remarks, 500);
  if (!CARE_OUTCOMES.includes(outcome)) throw careFail(400, "Choose the call result.");
  if (outcome === "Other" && remarks.length < 3) throw careFail(400, "Remarks are required for Other.");

  const ref = db.collection("careTasks").doc(cleanText(req.params.id, 80));
  const status = await db.runTransaction(async tx => {
    const task = await ownTask(tx, ref, me);
    if (outcome !== "Call Not Received" && !task.hasRecording) throw careFail(400, "Upload the call recording first.");

    const direct = me.trusted && outcome === "Customer Confirmed";
    const apply = direct ? await prepareOrderChange(tx, task, outcome, req.user.uid) : () => {};
    apply();

    const next = direct ? "Completed" : "Submitted";
    tx.update(ref, { status: next, outcome, remarks, direct, submittedAt: new Date().toISOString() });
    return next;
  });

  res.json({ ok: true, status });
}));
app.post("/api/care/tasks/:id/review", requireUser, requireAdmin, careRoute(async (req, res) => {
  const decision = cleanText(req.body?.decision, 10), note = cleanText(req.body?.note, 300);
  if (!["approve", "return", "close"].includes(decision)) throw careFail(400, "Invalid decision.");

  const ref = db.collection("careTasks").doc(cleanText(req.params.id, 80));
  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    if (!snap.exists) throw careFail(404, "Task not found.");
    const task = snap.data();
    if (decision !== "close" && task.status !== "Submitted") throw careFail(409, "This task is not waiting for verification.");
    if (task.status === "Completed") throw careFail(409, "This task is already completed.");

    const apply = decision === "approve" ? await prepareOrderChange(tx, task, task.outcome, req.user.uid) : () => {};
    apply();

    tx.update(ref, {
      status: decision === "return" ? "Returned" : "Completed",
      adminNote: note,
      reviewedAt: new Date().toISOString(),
      reviewedBy: req.user.uid,
      closedWithoutChange: decision === "close"
    });
  });

  res.json({ ok: true });
}));
app.get("/api/care/tasks/:id/recording", requireUser, requireAdmin, careRoute(async (req, res) => {
  const task = await db.collection("careTasks").doc(cleanText(req.params.id, 80)).get();
  if (!task.exists || !task.data().hasRecording) throw careFail(404, "Recording not found.");

  const rec = db.collection("callRecordings").doc(task.data().recordingId);
  const meta = await rec.get();
  if (!meta.exists) throw careFail(404, "Recording not found.");

  const parts = [];
  for (let i = 0; i < meta.data().chunks; i++) {
    parts.push(Buffer.from((await rec.collection("chunks").doc(String(i)).get()).data().data));
  }

  res.setHeader("Content-Type", meta.data().type);
  res.setHeader("Cache-Control", "no-store");
  res.send(Buffer.concat(parts));
}));

// ===============================
// VERIFY PAID ORDER
// ===============================
async function confirmPaidOrder(orderId) {
  if (typeof orderId !== "string" || !/^SI[0-9A-F]{32}$/.test(orderId)) return false;
  const ref = db.collection("orders").doc(orderId), snap = await ref.get();
  if (!snap.exists) return false;

  const order = snap.data();
  if (order.payment !== "Cashfree" || order.paymentStatus === "Verified") return false;

  const [cfOrder, payments] = await Promise.all([
    cashfreeRequest("/orders/" + encodeURIComponent(orderId)),
    cashfreeRequest("/orders/" + encodeURIComponent(orderId) + "/payments")
  ]);

  const successful = Array.isArray(payments) && payments.some(p =>
    p && p.cf_payment_status === "SUCCESS" &&
    Number(p.order_amount) === Number(order.total) &&
    p.payment_currency === "INR"
  );

  if (cfOrder.order_status !== "PAID" || !successful ||
      Number(cfOrder.order_amount) !== Number(order.total) ||
      cfOrder.order_currency !== "INR") return false;

  await ref.update({
    paymentStatus: "Verified",
    cashfreeStatus: "PAID",
    paidAt: admin.firestore.FieldValue.serverTimestamp()
  });
  return true;
}

// ===============================
// HEALTH + HOMEPAGE
// ===============================
app.get("/health", (_req, res) => res.json({ ok: true, service: "sudip-industry-payments" }));
const INDEX_FILE = path.join(__dirname, "index.html");

app.get("/", (_req, res) => {
  if (!fs.existsSync(INDEX_FILE)) return res.status(404).send("index.html not found. Please check your GitHub repository.");
  res.sendFile(INDEX_FILE);
});
app.get("/index.html", (_req, res) => res.sendFile(INDEX_FILE));
app.get("/panel", (req, res) => {
  if (req.path.endsWith("/")) return res.redirect(301, "/panel");
  res.sendFile(INDEX_FILE);
});

for (const name of ["manifest.webmanifest", "icon-192.png", "icon-512.png", "icon-maskable-512.png"]) {
  app.get("/" + name, (_req, res) => {
    if (name.endsWith(".webmanifest")) res.type("application/manifest+json");
    res.sendFile(path.join(__dirname, name));
  });
}
app.use("/assets", express.static(path.join(__dirname, "assets")));
app.get("/.well-known/assetlinks.json", (_req, res) => {
  const file = path.join(__dirname, "assetlinks.json");
  if (!fs.existsSync(file)) return res.status(404).json({ error: "assetlinks.json not added yet." });
  res.sendFile(file);
});

// ===============================
// CREATE CASHFREE ORDER
// ===============================
app.post("/api/payments/create-order", requireUser, async (req, res) => {
  try {
    const { customer = {}, items = [] } = req.body || {};
    const name = cleanText(customer.name, 80);
    const phone = cleanText(customer.phone, 10);
    const address = cleanText(customer.address, 300);
    const pin = cleanText(customer.pin, 6);

    if (name.length < 2 || !validPhone(phone) || address.length < 5 || !/^\d{6}$/.test(pin)) {
      return res.status(400).json({ error: "Please check your name, phone, address and PIN code." });
    }
    if (!Array.isArray(items) || items.length < 1 || items.length > 50) {
      return res.status(400).json({ error: "Your cart is empty or invalid." });
    }

    const cleanItems = [];
    let total = 0;

    for (const item of items) {
      const productId = cleanText(item?.id, 100), qty = Number(item?.qty);
      if (!productId || !Number.isInteger(qty) || qty < 1 || qty > 100) {
        return res.status(400).json({ error: "An item in your cart is invalid." });
      }

      const productSnap = await db.collection("products").doc(productId).get();
      if (!productSnap.exists) return res.status(400).json({ error: "A product in your cart is no longer available." });

      const product = productSnap.data();
      const price = Number(product.price), stock = Number(product.stock);
      if (product.sample || !Number.isFinite(price) || price < 0 || (Number.isFinite(stock) && stock < qty)) {
        return res.status(400).json({ error: "A product is unavailable or has insufficient stock." });
      }

      const sellerProductSnap = await db.collection("sellerProducts").doc(productId).get();
      const sellerUid = cleanText(product.sellerUid || (sellerProductSnap.exists ? sellerProductSnap.data().sellerUid : ""), 128);
      const line = { id: productId, name: cleanText(product.name, 120), price, qty };
      if (sellerUid) line.sellerUid = sellerUid;
      if (item.size !== undefined && item.size !== null && item.size !== "") {
        const size = cleanText(item.size, 30);
        if (!size) return res.status(400).json({ error: "Invalid product size." });
        line.size = size;
      }

      cleanItems.push(line);
      total += price * qty;
    }

    total = Math.round((total + Number.EPSILON) * 100) / 100;
    if (!Number.isFinite(total) || total <= 0 || total > 1000000) {
      return res.status(400).json({ error: "Invalid order total." });
    }

    const orderId = makeOrderId();
    const order = {
      ownerId: req.user.uid,
      email: cleanText(req.user.email || "", 254),
      name, phone, address, pin,
      items: cleanItems,
      total,
      payment: "Cashfree",
      paymentStatus: "Pending",
      status: "New",
      cashfreeOrderId: orderId,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await db.collection("orders").doc(orderId).create(order);

    try {
      const cfOrder = await cashfreeRequest("/orders", {
        method: "POST",
        headers: { "x-idempotency-key": crypto.randomUUID() },
        body: JSON.stringify({
          order_id: orderId,
          order_amount: total,
          order_currency: "INR",
          customer_details: {
            customer_id: req.user.uid.slice(0, 50),
            customer_name: name,
            customer_email: cleanText(req.user.email || "customer@sudip-industry.invalid", 254),
            customer_phone: phone
          },
          order_meta: {
            return_url: SITE_URL + "/?payment=return&order_id=" + encodeURIComponent(orderId),
            notify_url: process.env.CASHFREE_WEBHOOK_URL || undefined
          },
          order_note: "SUDIP INDUSTRY order " + orderId
        })
      });

      if (!cfOrder.payment_session_id) throw new Error("Cashfree did not return a payment session.");
      await db.collection("orders").doc(orderId).update({ cashfreePaymentSessionId: cfOrder.payment_session_id });
      return res.json({ orderId, paymentSessionId: cfOrder.payment_session_id });
    } catch (err) {
      await db.collection("orders").doc(orderId).update({
        paymentStatus: "Failed",
        cashfreeError: cleanText(err.message, 200)
      }).catch(() => {});
      throw err;
    }
  } catch (err) {
    console.error("Create order error:", err.message);
    return res.status(400).json({ error: err.message || "Unable to start payment. Please try again." });
  }
});

app.post("/api/payments/verify", requireUser, async (req, res) => {
  try {
    const orderId = cleanText(req.body?.orderId, 40);
    if (!/^SI[0-9A-F]{32}$/.test(orderId)) return res.status(400).json({ error: "Invalid order ID." });

    const ref = db.collection("orders").doc(orderId);
    const snap = await ref.get();
    if (!snap.exists || snap.data().ownerId !== req.user.uid) {
      return res.status(404).json({ error: "Order not found." });
    }

    await confirmPaidOrder(orderId);
    const fresh = await ref.get(), data = fresh.data();
    return res.json({ orderId, paymentStatus: data.paymentStatus, orderStatus: data.status });
  } catch (err) {
    console.error("Verify payment error:", err.message);
    return res.status(502).json({ error: "Payment confirmation is still pending. Please refresh My Orders shortly." });
  }
});

// ===============================
// SELLER PORTAL (seller.js + seller.html)
// A problem here must never stop the shop server.
// ===============================
try {
  require("./seller")(app, { express, db, crypto, requireUser, requireAdmin });
} catch (e) {
  console.error("Seller portal not started:", e.message);
}

// ===============================
// SHIPROCKET MULTI-SELLER INTEGRATION
// ===============================
try {
  require("./shiprocket")(app, { db, requireUser, requireAdmin });
  console.log("Shiprocket integration loaded.");
} catch (e) {
  console.error("Shiprocket integration not started:", e.message);
}

app.listen(PORT, "0.0.0.0", () => {
  console.log("SUDIP INDUSTRY server listening on port", PORT);
  console.log("Website URL:", SITE_URL);
});