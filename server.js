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

app.use(express.json({ limit: "250kb" }));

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
    if (!req.user || String(req.user.email || "").toLowerCase() !== ADMIN_EMAIL) {
      return res.status(403).json({ error: "Admin access required." });
    }
    const snap = await db.collection("admins").doc(req.user.uid).get();
    if (!snap.exists || snap.data()?.active !== true) return res.status(403).json({ error: "Admin access is not active." });
    next();
  } catch (e) {
    console.error("Admin verification failed:", e.message);
    return res.status(403).json({ error: "Could not verify Admin access." });
  }
}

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
    (html.match(/"price"\\s*:\\s*"?([0-9]+(?:\\.[0-9]{1,2})?)"?/i) || [])[1],
    (html.match(/₹\\s*([0-9,]+(?:\\.[0-9]{1,2})?)/) || [])[1]
  ];
  for (const value of candidates) {
    const n = Number(String(value || "").replace(/,/g, "").replace(/[^\\d.]/g, ""));
    if (Number.isFinite(n) && n > 0 && n <= 10000000) return n;
  }
  return null;
}
app.post("/api/products/import-preview", requireUser, requireAdmin, async (req, res) => {
  try {
    let target;
    try { target = new URL(String(req.body?.url || "")); } catch (_) { return res.status(400).json({ error: "Enter a valid Meesho product link." }); }
    const allowedHost = host => ["meesho.com", "www.meesho.com"].includes(host.toLowerCase());
    if (target.protocol !== "https:" || !allowedHost(target.hostname) || target.username || target.password) {
      return res.status(400).json({ error: "Only an HTTPS Meesho product link is allowed." });
    }
    let response;
    try {
      response = await fetch(target.href, {
        method: "GET", redirect: "manual", signal: AbortSignal.timeout(9000),
        headers: { "User-Agent": "Mozilla/5.0 (compatible; SUDIPINDUSTRY-ProductPreview/1.0)", "Accept": "text/html,application/xhtml+xml" }
      });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const next = new URL(response.headers.get("location") || "", target);
        if (next.protocol !== "https:" || !allowedHost(next.hostname)) return res.status(422).json({ extracted: false, message: "Meesho redirect could not be safely followed. Enter product details manually." });
        response = await fetch(next.href, { redirect: "manual", signal: AbortSignal.timeout(9000), headers: { "User-Agent": "Mozilla/5.0 (compatible; SUDIPINDUSTRY-ProductPreview/1.0)", "Accept": "text/html,application/xhtml+xml" } });
      }
    } catch (e) {
      return res.status(422).json({ extracted: false, message: "Meesho তথ্য এখন পাওয়া যাচ্ছে না। Product name, price ও ছবি হাতে দিন।" });
    }
    if (!response.ok || !String(response.headers.get("content-type") || "").includes("text/html")) {
      return res.status(422).json({ extracted: false, message: "Meesho product details পাওয়া যায়নি। হাতে পূরণ করুন।" });
    }
    const reader = response.body.getReader(), chunks = []; let total = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      total += value.byteLength; if (total > 1800000) { await reader.cancel(); return res.status(422).json({ extracted: false, message: "Product page খুব বড়। তথ্য হাতে পূরণ করুন।" }); }
      chunks.push(Buffer.from(value));
    }
    const html = Buffer.concat(chunks).toString("utf8");
    const name = cleanText(decodeHtml(metaValue(html, ["og:title", "twitter:title"])).replace(/\\s*[|–-]\\s*Meesho.*$/i, ""), 120);
    const description = cleanText(metaValue(html, ["og:description", "description", "twitter:description"]), 1000);
    const price = meeshoPriceFromHtml(html);
    return res.json({ extracted: !!(name || price || description), name, description, price, message: name || price || description ? "Available product details extracted. Please verify before publishing." : "Meesho page did not expose public product details. Enter them manually." });
  } catch (e) {
    console.error("Meesho preview error:", e.message);
    return res.status(500).json({ extracted: false, message: "Could not preview this product. Enter details manually." });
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
        !/^data:image\\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(image) ||
        typeof thumb !== "string" || thumb.length > 28000 ||
        !/^data:image\\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(thumb)) {
      return res.status(400).json({ error: "Upload a valid compressed JPEG product photo and thumbnail." });
    }

    let sourceUrl = "";
    if (b.sourceUrl) {
      try {
        const source = new URL(String(b.sourceUrl));
        if (source.protocol !== "https:" || !/(^|\\.)meesho\\.com$/i.test(source.hostname) || source.username || source.password) {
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
  return typeof photo === "string" && photo.length <= 140000 && /^data:image\\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(photo);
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
    if (fullName.length < 2 || !["Manager", "Employee", CARE_ROLE].includes(role) || !/^\\d{4}-\\d{2}-\\d{2}$/.test(dob) ||
        !/^\\d{12}$/.test(aadhaar) || (pan && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) ||
        !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !validPhone(mobile) || address.length < 5 || address.length > 500 || !validMemberPhoto(photo)) {
      return res.status(400).json({ error: "Check all fields. Aadhaar must be 12 digits, PAN (if entered) must be valid, mobile must be a 10-digit Indian number and photo must be a compressed JPEG." });
    }
    const existing = await db.collection("members").where("email", "==", email).limit(1).get();
    if (!existing.empty) return res.status(409).json({ error: "A member record already exists for this email." });
    const privateData = { aadhaar: encryptMemberValue(aadhaar), pan: pan ? encryptMemberValue(pan) : null, createdAt: admin.firestore.FieldValue.serverTimestamp() };
    const id = crypto.randomUUID();
    const publicData = { fullName, role, dob, email, mobile, address, photo, status: "Pending", siin: "", rejectionReason: "", createdBy: req.user.uid, createdAt: admin.firestore.FieldValue.serverTimestamp() };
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
        if (p.exists) { const v = p.data(); aadhaarMasked = maskAadhaar(decryptMemberValue(v.aadhaar)); panMasked = v.pan ? maskPan(decryptMemberValue(v.pan)) : "Not provided"; }
      } catch (e) { console.error("Private member data mask failed:", e.message); }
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
      const [memberSnap, registrySnap, counterSnap] = await Promise.all([tx.get(memberRef), tx.get(registryRef), tx.get(counterRef)]);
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
      tx.create(registryRef, { memberId: id, email: m.email, role: m.role, assignedAt: admin.firestore.FieldValue.serverTimestamp(), assignedBy: req.user.uid });
      tx.set(counterRef, { lastAssigned: Number(siin), updatedAt: admin.firestore.FieldValue.serverTimestamp() });
      tx.update(memberRef, { status: "Approved", siin, rejectionReason: "", approvedAt: admin.firestore.FieldValue.serverTimestamp(), approvedBy: req.user.uid });
      if (m.role === CARE_ROLE) {
        tx.set(staffRef, { ...old, email: m.email, name: m.fullName, phone: m.mobile, active: true, trusted: false, linkedUid: old.linkedUid || "", memberId: id, createdAt: old.createdAt || new Date().toISOString() });
      } else if (m.role === "Manager") {
        tx.set(staffRef, { ...old, email: m.email, name: m.fullName, active: true, linkedUid: old.linkedUid || "", memberId: id, createdAt: old.createdAt || new Date().toISOString() });
      } else {
        tx.set(staffRef, { ...old, email: m.email, name: m.fullName, phone: m.mobile, status: "Active", linkedUid: old.linkedUid || "", memberId: id, createdAt: old.createdAt || new Date().toISOString() });
      }
    });
    return res.json({ ok: true, siin, message: "Member approved and SIIN assigned." });
  } catch (e) {
    const known = {
      MEMBER_NOT_FOUND: [404, "Member not found."],
      MEMBER_ALREADY_REVIEWED: [409, "This member has already been reviewed."],
      SIIN_ALREADY_USED: [409, "This SIIN is already assigned."]
    };
    if (known[e.message]) return res.status(known[e.message][0]).json({ error: known[e.message][1] });
    if (String(e.message).startsWith("SIIN_NOT_NEXT:")) return res.status(409).json({ error: "Next available SIIN is " + e.message.split(":")[1] + "." });
    console.error("Approve member error:", e.message);
    return res.status(500).json({ error: "Could not approve member." });
  }
});

// Admin rejects a pending member.
app.post("/api/members/:id/reject", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80);
    const reason = cleanText(req.body?.reason, 300);
    if (reason.length < 3) return res.status(400).json({ error: "Enter a rejection reason." });
    const ref = db.collection("members").doc(id);
    const snap = await ref.get();
    if (!snap.exists) return res.status(404).json({ error: "Member not found." });
    if (snap.data().status !== "Pending") return res.status(409).json({ error: "This member has already been reviewed." });
    await ref.update({ status: "Rejected", rejectionReason: reason, rejectedAt: admin.firestore.FieldValue.serverTimestamp(), rejectedBy: req.user.uid });
    return res.json({ ok: true });
  } catch (e) {
    console.error("Reject member error:", e.message);
    return res.status(500).json({ error: "Could not reject member." });
  }
});

// Member reads their own record. Private Aadhaar/PAN are never returned.
app.get("/api/members/me", requireUser, async (req, res) => {
  try {
    const email = cleanText(req.user.email || "", 254).toLowerCase();
    const snap = await db.collection("members").where("email", "==", email).limit(1).get();
    if (snap.empty) return res.status(404).json({ error: "Member record not found." });
    const d = snap.docs[0];
    return res.json(memberPublicData({ id: d.id, ...d.data() }));
  } catch (e) {
    console.error("Member self lookup error:", e.message);
    return res.status(500).json({ error: "Could not load your member record." });
  }
});

// ===============================
// MEMBER STATUS / PROFILE
// ===============================
app.get("/api/member/status", requireUser, async (req, res) => {
  try {
    const email = cleanText(req.user.email || "", 254).toLowerCase();
    const snap = await db.collection("members").where("email", "==", email).limit(1).get();
    if (snap.empty) return res.json({ registered: false });
    const d = snap.docs[0], m = d.data();
    return res.json({ registered: true, id: d.id, status: m.status, role: m.role, siin: m.siin || "", rejectionReason: m.rejectionReason || "" });
  } catch (e) {
    console.error("Member status error:", e.message);
    return res.status(500).json({ error: "Could not load member status." });
  }
});