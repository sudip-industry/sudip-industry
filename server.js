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
// Best-effort public metadata + normal browser fallback.
// No login, CAPTCHA or protection bypass.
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
async function meeshoBrowserPreview(url) {
  let browser;
  try {
    const { chromium } = require("playwright");
    browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const context = await browser.newContext({
      userAgent: "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
      locale: "en-IN"
    });
    await context.route("**/*", route => {
      let parsed;
      try { parsed = new URL(route.request().url()); } catch (_) { return route.abort(); }
      if (parsed.protocol !== "https:" || !/(^|\.)meesho\.com$/i.test(parsed.hostname)) return route.abort();
      return route.continue();
    });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 18000 });
    await page.waitForTimeout(1800);
    const finalUrl = new URL(page.url());
    if (finalUrl.protocol !== "https:" || !/(^|\.)meesho\.com$/i.test(finalUrl.hostname)) return null;
    const data = await page.evaluate(() => {
      const meta = key => document.querySelector(`meta[property="${key}"],meta[name="${key}"]`)?.content || "";
      const text = selectors => {
        for (const selector of selectors) {
          const value = document.querySelector(selector)?.textContent?.trim();
          if (value) return value;
        }
        return "";
      };
      let structured = [];
      for (const node of document.querySelectorAll('script[type="application/ld+json"]')) {
        try {
          const parsed = JSON.parse(node.textContent || "null");
          structured.push(...(Array.isArray(parsed) ? parsed : [parsed]));
        } catch (_) {}
      }
      const product = structured.find(x => x && (x['@type'] === 'Product' || (Array.isArray(x['@type']) && x['@type'].includes('Product')))) || {};
      const offer = Array.isArray(product.offers) ? product.offers[0] : (product.offers || {});
      const image = Array.isArray(product.image) ? product.image[0] : (product.image || meta("og:image"));
      return {
        name: product.name || meta("og:title") || text(["h1", "[data-testid*='product-title']"]),
        description: product.description || meta("og:description") || meta("description"),
        price: offer.price || offer.lowPrice || meta("product:price:amount") || text(["[class*='price']", "[data-testid*='price']"]),
        image: typeof image === "string" ? image : (image?.url || "")
      };
    });
    const name = cleanText(decodeHtml(data.name).replace(/\s*[|–-]\s*Meesho.*$/i, ""), 120);
    const description = cleanText(decodeHtml(data.description), 1000);
    const price = Number(String(data.price || "").replace(/,/g, "").replace(/[^\d.]/g, ""));
    let image = "";
    try {
      const imageUrl = new URL(data.image, finalUrl);
      if (imageUrl.protocol === "https:" && /(^|\.)meesho\.com$/i.test(imageUrl.hostname)) image = imageUrl.href;
    } catch (_) {}
    return { name, description, price: Number.isFinite(price) && price > 0 && price <= 10000000 ? price : null, image };
  } catch (e) {
    console.warn("Meesho browser preview unavailable:", e.message);
    return null;
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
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
      const browserData = await meeshoBrowserPreview(target.href);
      if (browserData && (browserData.name || browserData.price || browserData.description || browserData.image)) {
        return res.json({ extracted: true, ...browserData, message: "Product details collected by browser. Please verify before importing." });
      }
      return res.status(422).json({ extracted: false, message: "Meesho তথ্য পাওয়া যায়নি। Browser fallback-ও সফল হয়নি; তথ্য হাতে দিন।" });
    }
    if (!response.ok || !String(response.headers.get("content-type") || "").includes("text/html")) {
      const browserData = await meeshoBrowserPreview(target.href);
      if (browserData && (browserData.name || browserData.price || browserData.description || browserData.image)) {
        return res.json({ extracted: true, ...browserData, message: "Product details collected by browser. Please verify before importing." });
      }
      return res.status(422).json({ extracted: false, message: "Meesho product details পাওয়া যায়নি। হাতে পূরণ করুন।" });
    }
    const reader = response.body.getReader(), chunks = []; let total = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      total += value.byteLength; if (total > 1800000) { await reader.cancel(); return res.status(422).json({ extracted: false, message: "Product page খুব বড়। তথ্য হাতে পূরণ করুন।" }); }
      chunks.push(Buffer.from(value));
    }
    const html = Buffer.concat(chunks).toString("utf8");
    let name = cleanText(decodeHtml(metaValue(html, ["og:title", "twitter:title"])).replace(/\s*[|–-]\s*Meesho.*$/i, ""), 120);
    let description = cleanText(metaValue(html, ["og:description", "description", "twitter:description"]), 1000);
    let price = meeshoPriceFromHtml(html);
    let image = metaValue(html, ["og:image", "twitter:image"]);

    if (!name && !price && !description && !image) {
      const browserData = await meeshoBrowserPreview(target.href);
      if (browserData) ({ name, description, price, image } = browserData);
    }
    return res.json({
      extracted: !!(name || price || description || image), name, description, price,
      image, message: name || price || description || image
        ? "Product details collected. Please verify all fields before importing."
        : "Meesho did not provide public product details. Please enter them manually."
    });
  } catch (e) {
    console.error("Meesho preview error:", e.message);
    return res.status(500).json({ extracted: false, message: "Could not preview this product. Enter details manually." });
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
// ===============================
async function requireMember(req, res, next) {
  try {
    const snap = await db.collection("members").doc(req.user.uid).get();
    if (!snap.exists || snap.data()?.status !== "approved") return res.status(403).json({ error: "Approved member access required." });
    req.member = snap.data();
    next();
  } catch (e) {
    console.error("Member verification failed:", e.message);
    return res.status(500).json({ error: "Could not verify member access." });
  }
}

// ===============================
// CASHFREE PAYMENT ORDER
// ===============================
app.post("/api/payments/create-order", requireUser, async (req, res) => {
  try {
    const amount = Number(req.body?.amount);
    const customerName = cleanText(req.body?.customerName, 100);
    const customerEmail = cleanText(req.body?.customerEmail || req.user.email, 150);
    const customerPhone = cleanText(req.body?.customerPhone, 10);
    if (!Number.isFinite(amount) || amount < 1 || amount > 1000000) return res.status(400).json({ error: "Invalid payment amount." });
    if (!customerName || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customerEmail) || !validPhone(customerPhone)) {
      return res.status(400).json({ error: "Enter valid customer details." });
    }
    const orderId = makeOrderId();
    const order = await cashfreeRequest("/orders", {
      method: "POST",
      body: JSON.stringify({
        order_id: orderId,
        order_amount: Number(amount.toFixed(2)),
        order_currency: "INR",
        customer_details: {
          customer_id: req.user.uid,
          customer_name: customerName,
          customer_email: customerEmail,
          customer_phone: customerPhone
        },
        order_meta: {
          return_url: `${SITE_URL}/payment-return.html?order_id=${orderId}`
        }
      })
    });
    await db.collection("paymentOrders").doc(orderId).set({
      orderId, uid: req.user.uid, amount: Number(amount.toFixed(2)), currency: "INR",
      status: "CREATED", createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
    return res.json({ orderId, paymentSessionId: order.payment_session_id, paymentUrl: order.payment_link || null });
  } catch (e) {
    console.error("Create payment order failed:", e.message);
    return res.status(500).json({ error: e.message || "Unable to create payment order." });
  }
});

// ===============================
// CONFIRM PAID ORDER
// ===============================
async function confirmPaidOrder(orderId) {
  const orderRef = db.collection("paymentOrders").doc(orderId);
  const orderSnap = await orderRef.get();
  if (!orderSnap.exists) throw new Error("Payment order not found.");
  const data = orderSnap.data();
  if (data.status === "PAID") return data;
  const result = await cashfreeRequest(`/orders/${encodeURIComponent(orderId)}`);
  if (result.order_status !== "PAID") throw new Error("Cashfree order is not paid.");
  await orderRef.update({
    status: "PAID",
    paidAt: admin.firestore.FieldValue.serverTimestamp(),
    cashfreeOrderStatus: result.order_status
  });
  return { ...data, status: "PAID" };
}
app.get("/api/payments/verify/:orderId", requireUser, async (req, res) => {
  try {
    const orderId = cleanText(req.params.orderId, 80);
    const snap = await db.collection("paymentOrders").doc(orderId).get();
    if (!snap.exists || snap.data().uid !== req.user.uid) return res.status(404).json({ error: "Payment order not found." });
    const data = await confirmPaidOrder(orderId);
    return res.json({ status: data.status });
  } catch (e) {
    console.error("Payment verification failed:", e.message);
    return res.status(400).json({ error: "Payment is not confirmed yet." });
  }
});

// ===============================
// MEMBER PROFILE
// ===============================
app.get("/api/member/profile", requireUser, requireMember, async (req, res) => {
  return res.json({ member: req.member });
});

// ===============================
// MEMBER IDENTITY CARD DATA
// ===============================
app.get("/api/member/identity-card", requireUser, requireMember, async (req, res) => {
  try {
    const member = req.member;
    if (!member.siIn || !/^\d+$/.test(String(member.siIn))) return res.status(404).json({ error: "Identity number is not assigned yet." });
    return res.json({
      siIn: String(member.siIn),
      name: cleanText(member.name, 120),
      role: cleanText(member.role, 40),
      photoURL: cleanText(member.photoURL, 1000),
      status: member.status
    });
  } catch (e) {
    console.error("Identity card error:", e.message);
    return res.status(500).json({ error: "Could not load identity card." });
  }
});

// ===============================
// ADMIN MEMBER APPROVAL
// ===============================
app.get("/api/admin/members/pending", requireUser, requireAdmin, async (req, res) => {
  try {
    const snap = await db.collection("members").where("status", "==", "pending").get();
    return res.json({ members: snap.docs.map(doc => ({ id: doc.id, ...doc.data() })) });
  } catch (e) {
    console.error("Pending members error:", e.message);
    return res.status(500).json({ error: "Could not load pending members." });
  }
});
app.post("/api/admin/members/:uid/approve", requireUser, requireAdmin, async (req, res) => {
  try {
    const uid = cleanText(req.params.uid, 128);
    const siIn = cleanText(String(req.body?.siIn || ""), 20);
    if (!/^\d{6,}$/.test(siIn)) return res.status(400).json({ error: "SIIN must contain at least 6 digits." });
    const memberRef = db.collection("members").doc(uid);
    await db.runTransaction(async tx => {
      const memberSnap = await tx.get(memberRef);
      if (!memberSnap.exists) throw new Error("Member not found.");
      const duplicate = await db.collection("members").where("siIn", "==", siIn).get();
      if (!duplicate.empty && !duplicate.docs.some(d => d.id === uid)) throw new Error("SIIN already assigned.");
      tx.update(memberRef, {
        siIn,
        status: "approved",
        approvedAt: admin.firestore.FieldValue.serverTimestamp(),
        approvedBy: req.user.uid
      });
    });
    return res.json({ success: true, siIn });
  } catch (e) {
    console.error("Member approval failed:", e.message);
    return res.status(400).json({ error: e.message || "Could not approve member." });
  }
});

// ===============================
// ADMIN MEMBER LIST
// ===============================
app.get("/api/admin/members", requireUser, requireAdmin, async (req, res) => {
  try {
    const snap = await db.collection("members").get();
    return res.json({ members: snap.docs.map(doc => ({ id: doc.id, ...doc.data() })) });
  } catch (e) {
    console.error("Admin member list error:", e.message);
    return res.status(500).json({ error: "Could not load members." });
  }
});

// ===============================
// CUSTOMER CARE TASKS
// ===============================
app.get("/api/admin/customer-care/tasks", requireUser, requireAdmin, async (req, res) => {
  try {
    const snap = await db.collection("customerCareTasks").orderBy("createdAt", "desc").limit(100).get();
    return res.json({ tasks: snap.docs.map(doc => ({ id: doc.id, ...doc.data() })) });
  } catch (e) {
    console.error("Customer care tasks error:", e.message);
    return res.status(500).json({ error: "Could not load customer care tasks." });
  }
});
app.post("/api/admin/customer-care/tasks", requireUser, requireAdmin, async (req, res) => {
  try {
    const title = cleanText(req.body?.title, 160);
    const description = cleanText(req.body?.description, 2000);
    const assignedTo = cleanText(req.body?.assignedTo, 128);
    if (!title) return res.status(400).json({ error: "Task title is required." });
    const ref = await db.collection("customerCareTasks").add({
      title, description, assignedTo, status: "pending",
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      createdBy: req.user.uid
    });
    return res.json({ success: true, id: ref.id });
  } catch (e) {
    console.error("Create customer care task error:", e.message);
    return res.status(500).json({ error: "Could not create task." });
  }
});
app.patch("/api/admin/customer-care/tasks/:id", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 128);
    const status = cleanText(req.body?.status, 30);
    if (!["pending", "in-progress", "completed", "cancelled"].includes(status)) return res.status(400).json({ error: "Invalid task status." });
    await db.collection("customerCareTasks").doc(id).update({
      status,
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedBy: req.user.uid
    });
    return res.json({ success: true });
  } catch (e) {
    console.error("Update customer care task error:", e.message);
    return res.status(500).json({ error: "Could not update task." });
  }
});

// ===============================
// CUSTOMER CARE CALL RECORDINGS
// ===============================
app.post("/api/admin/customer-care/recordings", requireUser, requireAdmin, async (req, res) => {
  try {
    const url = cleanText(req.body?.url, 2000);
    const title = cleanText(req.body?.title, 160);
    const customer = cleanText(req.body?.customer, 120);
    if (!url || !/^https:\/\//i.test(url)) return res.status(400).json({ error: "A secure recording URL is required." });
    const ref = await db.collection("customerCareRecordings").add({
      url, title, customer,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      createdBy: req.user.uid
    });
    return res.json({ success: true, id: ref.id });
  } catch (e) {
    console.error("Save recording error:", e.message);
    return res.status(500).json({ error: "Could not save recording." });
  }
});
app.get("/api/admin/customer-care/recordings", requireUser, requireAdmin, async (req, res) => {
  try {
    const snap = await db.collection("customerCareRecordings").orderBy("createdAt", "desc").limit(100).get();
    return res.json({ recordings: snap.docs.map(doc => ({ id: doc.id, ...doc.data() })) });
  } catch (e) {
    console.error("Load recordings error:", e.message);
    return res.status(500).json({ error: "Could not load recordings." });
  }
});

// ===============================
// HEALTH CHECK
// ===============================
app.get("/health", (req, res) => res.json({ ok: true }));

// ===============================
// START SERVER
// ===============================
app.listen(PORT, () => {
  console.log(`SUDIP INDUSTRY server running on port ${PORT}`);
});