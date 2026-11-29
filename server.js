const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const admin = require("firebase-admin");

// Playwright optional: Chromium unavailable হলেও server চালু থাকবে।
let meeshoChromium = null;
try { meeshoChromium = require("playwright").chromium; }
catch (_) { console.warn("Playwright is not installed; Meesho preview will use public HTML metadata only."); }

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
// Public page extraction only.
// No login, CAPTCHA bypass or protection evasion.
// ===============================
function decodeHtml(value) {
  return String(value || "")
    .replace(/&amp;/gi, "&").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_, n) => {
      try { return String.fromCodePoint(Number(n)); } catch (_) { return ""; }
    })
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => {
      try { return String.fromCodePoint(parseInt(n, 16)); } catch (_) { return ""; }
    });
}

function metaValue(html, keys) {
  for (const key of keys) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const patterns = [
      new RegExp(`<meta\\b[^>]*(?:property|name)\\s*=\\s*["']${escaped}["'][^>]*content\\s*=\\s*["']([^"']*)["'][^>]*>`, "i"),
      new RegExp(`<meta\\b[^>]*content\\s*=\\s*["']([^"']*)["'][^>]*(?:property|name)\\s*=\\s*["']${escaped}["'][^>]*>`, "i")
    ];
    for (const re of patterns) {
      const m = html.match(re);
      if (m) return decodeHtml(m[1]);
    }
  }
  return "";
}

function meeshoPriceFromHtml(html) {
  const candidates = [
    metaValue(html, ["product:price:amount", "og:price:amount"]),
    (html.match(/"price"\s*:\s*"?([0-9]+(?:\.[0-9]{1,2})?)"?/i) || [])[1],
    (html.match(/₹\s*([0-9,]+(?:\.[0-9]{1,2})?)/) || [])[1]
  ];

  for (const value of candidates) {
    const n = Number(String(value || "").replace(/,/g, "").replace(/[^\d.]/g, ""));
    if (Number.isFinite(n) && n > 0 && n <= 10000000) return n;
  }
  return null;
}

function extractMeeshoDetails(html) {
  const result = { name: "", description: "", price: null, image: "" };
  const candidates = [];

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;

  while ((match = scriptRe.exec(html)) !== null) {
    const attrs = match[1] || "";
    const body = match[2] || "";

    if (/application\/ld\+json/i.test(attrs) || /__NEXT_DATA__/i.test(attrs)) {
      try {
        candidates.push(JSON.parse(body.trim()));
      } catch (_) {}
    }
  }

  let visited = 0;

  const walk = (value) => {
    if (!value || typeof value !== "object" || visited++ > 30000) return;

    if (Array.isArray(value)) {
      for (const item of value) walk(item);
      return;
    }

    const type = String(value["@type"] || value.type || "").toLowerCase();
    const offers = value.offers && (Array.isArray(value.offers) ? value.offers[0] : value.offers);

    const candidateName = typeof value.name === "string"
      ? value.name
      : (typeof value.title === "string" ? value.title : "");

    const candidateDescription = typeof value.description === "string"
      ? value.description
      : "";

    const candidatePrice = offers && offers.price != null
      ? offers.price
      : value.price;

    if ((type.includes("product") || (candidateName && (candidatePrice != null || candidateDescription))) && candidateName) {
      if (!result.name && candidateName.length < 300) {
        result.name = cleanText(decodeHtml(candidateName), 120);
      }

      if (!result.description && candidateDescription) {
        result.description = cleanText(decodeHtml(candidateDescription), 1000);
      }

      const n = Number(String(candidatePrice == null ? "" : candidatePrice).replace(/,/g, ""));
      if (result.price == null && Number.isFinite(n) && n > 0 && n <= 10000000) {
        result.price = n;
      }

      const img = value.image;
      const imageUrl = typeof img === "string"
        ? img
        : Array.isArray(img)
          ? (typeof img[0] === "string" ? img[0] : img[0]?.url)
          : img?.url;

      if (!result.image && typeof imageUrl === "string" && /^https:\/\//i.test(imageUrl)) {
        result.image = imageUrl.slice(0, 2000);
      }
    }

    for (const [key, child] of Object.entries(value)) {
      if (key === "image" && !result.image) {
        const u = typeof child === "string"
          ? child
          : Array.isArray(child)
            ? child[0]
            : child?.url;

        if (typeof u === "string" && /^https:\/\//i.test(u)) {
          result.image = u.slice(0, 2000);
        }
      }

      if (child && typeof child === "object") walk(child);
    }
  };

  for (const item of candidates) walk(item);

  if (!result.name) {
    result.name = cleanText(
      metaValue(html, ["og:title", "twitter:title"]).replace(/\s*[|–-]\s*Meesho.*$/i, ""),
      120
    );
  }

  if (!result.description) {
    result.description = cleanText(
      metaValue(html, ["og:description", "description", "twitter:description"]),
      1000
    );
  }

  if (result.price == null) result.price = meeshoPriceFromHtml(html);
  if (!result.image) result.image = metaValue(html, ["og:image", "twitter:image"]);

  if (/^(meesho|access denied|just a moment|attention required)/i.test(result.name)) {
    result.name = "";
  }

  return result;
}

function allowedMeeshoHost(hostname) {
  const host = String(hostname || "").toLowerCase();
  return host === "meesho.com" || host.endsWith(".meesho.com");
}

async function fetchMeeshoRenderedHtml(url) {
  if (!meeshoChromium) return "";

  let browser;

  try {
    browser = await meeshoChromium.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
    });

    const context = await browser.newContext({
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      viewport: { width: 1280, height: 900 },
      javaScriptEnabled: true
    });

    const page = await context.newPage();
    page.setDefaultNavigationTimeout(16000);

    await page.route("**/*", route => {
      try {
        const requestUrl = new URL(route.request().url());

        if (requestUrl.protocol !== "https:" || !allowedMeeshoHost(requestUrl.hostname)) {
          return route.abort();
        }

        if (["image", "media", "font"].includes(route.request().resourceType())) {
          return route.abort();
        }

        return route.continue();
      } catch (_) {
        return route.abort();
      }
    });

    const response = await page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: 16000
    });

    if (!response || response.status() >= 400) return "";

    await page.waitForTimeout(2200);

    const html = await page.content();
    if (html.length > 1800000) return "";

    const bodyText = await page.locator("body").innerText({ timeout: 2500 }).catch(() => "");

    if (/captcha|verify you are human|access denied|request blocked|security check/i.test(bodyText.slice(0, 12000))) {
      return "";
    }

    return html;

  } catch (e) {
    console.warn("Meesho browser preview unavailable:", cleanText(e.message, 180));
    return "";
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

app.post("/api/products/import-preview", requireUser, requireAdmin, async (req, res) => {
  try {
    let target;

    try {
      target = new URL(String(req.body?.url || ""));
    } catch (_) {
      return res.status(400).json({ error: "Enter a valid Meesho product link." });
    }

    if (
      target.protocol !== "https:" ||
      !["meesho.com", "www.meesho.com"].includes(target.hostname.toLowerCase()) ||
      target.username ||
      target.password
    ) {
      return res.status(400).json({ error: "Only an HTTPS Meesho product link is allowed." });
    }

    // প্রথমে JavaScript-rendered public page পড়ার চেষ্টা।
    let html = await fetchMeeshoRenderedHtml(target.href);

    let details = html
      ? extractMeeshoDetails(html)
      : { name: "", description: "", price: null, image: "" };

    // Chromium unavailable হলে সাধারণ public HTML fallback।
    if (!details.name && details.price == null && !details.description) {
      try {
        const response = await fetch(target.href, {
          method: "GET",
          redirect: "manual",
          signal: AbortSignal.timeout(9000),
          headers: {
            "User-Agent": "Mozilla/5.0 (compatible; SUDIPINDUSTRY-ProductPreview/1.0)",
            "Accept": "text/html,application/xhtml+xml"
          }
        });

        if ([301, 302, 303, 307, 308].includes(response.status)) {
          const next = new URL(response.headers.get("location") || "", target);

          if (next.protocol === "https:" && allowedMeeshoHost(next.hostname)) {
            const redirected = await fetch(next.href, {
              redirect: "manual",
              signal: AbortSignal.timeout(9000),
              headers: {
                "User-Agent": "Mozilla/5.0 (compatible; SUDIPINDUSTRY-ProductPreview/1.0)",
                "Accept": "text/html,application/xhtml+xml"
              }
            });

            if (
              redirected.ok &&
              String(redirected.headers.get("content-type") || "").includes("text/html")
            ) {
              const text = await redirected.text();

              if (text.length <= 1800000) {
                html = text;
                details = extractMeeshoDetails(html);
              }
            }
          }
        } else if (
          response.ok &&
          String(response.headers.get("content-type") || "").includes("text/html")
        ) {
          const text = await response.text();

          if (text.length <= 1800000) {
            html = text;
            details = extractMeeshoDetails(html);
          }
        }
      } catch (e) {
        console.warn("Meesho basic HTML preview failed:", cleanText(e.message, 160));
      }
    }

    const extracted = !!(
      details.name ||
      details.price != null ||
      details.description
    );

    return res.status(extracted ? 200 : 422).json({
      extracted,
      name: details.name,
      description: details.description,
      price: details.price,
      image: details.image,
      message: extracted
        ? "Product details found where publicly available. Please verify all fields before publishing."
        : "Meesho product details পাওয়া যায়নি। Meesho page তথ্য প্রকাশ করেনি বা verification দেখিয়েছে। হাতে পূরণ করুন।"
    });

  } catch (e) {
    console.error("Meesho preview error:", e.message);
    return res.status(500).json({
      extracted: false,
      message: "Could not preview this product. Enter details manually."
    });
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

        if (
          source.protocol !== "https:" ||
          !/(^|\.)meesho\.com$/i.test(source.hostname) ||
          source.username ||
          source.password
        ) {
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
      id,
      name,
      cat,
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

    return res.status(201).json({
      ok: true,
      id,
      message: "Product uploaded successfully."
    });

  } catch (e) {
    console.error("Meesho product upload error:", e.message);
    return res.status(500).json({
      error: "Could not upload this product. Please try again."
    });
  }
});

// ===============================
// CASHFREE HELPERS
// ===============================
function cashfreeHeaders() {
  const appId = process.env.CASHFREE_APP_ID;
  const secret = process.env.CASHFREE_SECRET_KEY;

  if (!appId || !secret) {
    throw new Error("Cashfree credentials are not configured on the server.");
  }

  return {
    "Content-Type": "application/json",
    "x-client-id": appId,
    "x-client-secret": secret,
    "x-api-version": CASHFREE_API_VERSION
  };
}

async function cashfreeRequest(pathname, options = {}) {
  const response = await fetch(CASHFREE_BASE + pathname, {
    ...options,
    headers: {
      ...cashfreeHeaders(),
      ...(options.headers || {})
    }
  });

  const body = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error("Cashfree API error:", response.status, JSON.stringify(body).slice(0, 1200));
    throw new Error("Cashfree could not process the payment request.");
  }

  return body;
}

function cleanText(v, max) {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}

function validPhone(v) {
  return /^[6-9][0-9]{9}$/.test(v);
}

function makeOrderId() {
  return "SI" + crypto.randomBytes(16).toString("hex").toUpperCase();
}

// ===============================
// MEMBER MANAGEMENT SECURITY
// Aadhaar/PAN are encrypted and stored only in memberPrivate.
// Set MEMBER_ENCRYPTION_KEY to exactly 64 hexadecimal characters (32 bytes).
// ===============================
function memberEncryptionKey() {
  const raw = String(process.env.MEMBER_ENCRYPTION_KEY || "").trim();

  if (!/^[a-fA-F0-9]{64}$/.test(raw)) {
    throw new Error("MEMBER_ENCRYPTION_KEY is not configured correctly (use 64 hex characters). ");
  }

  return Buffer.from(raw, "hex");
}

function encryptMemberValue(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", memberEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);

  return {
    iv: iv.toString("base64"),
    data: encrypted.toString("base64"),
    tag: cipher.getAuthTag().toString("base64")
  };
}

function decryptMemberValue(value) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    memberEncryptionKey(),
    Buffer.from(value.iv, "base64")
  );

  decipher.setAuthTag(Buffer.from(value.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(value.data, "base64")),
    decipher.final()
  ]).toString("utf8");
}

function maskAadhaar(value) {
  return "XXXX-XXXX-" + String(value).slice(-4);
}

function maskPan(value) {
  return String(value).slice(0, 2) + "*****" + String(value).slice(-2);
}

function validMemberPhoto(photo) {
  return typeof photo === "string" &&
    photo.length <= 140000 &&
    /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(photo);
}

function memberPublicData(x) {
  return {
    id: x.id,
    fullName: x.fullName,
    role: x.role,
    dob: x.dob,
    email: x.email,
    mobile: x.mobile,
    address: x.address,
    photo: x.photo || "",
    status: x.status,
    siin: x.siin || "",
    createdAt: x.createdAt || null,
    approvedAt: x.approvedAt || null,
    rejectionReason: x.rejectionReason || ""
  };
}

const staffCollection = role =>
  role === "Manager"
    ? "managers"
    : role === CARE_ROLE
      ? "careExecutives"
      : "employeesByEmail";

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

    if (
      fullName.length < 2 ||
      !["Manager", "Employee", CARE_ROLE].includes(role) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(dob) ||
      !/^\d{12}$/.test(aadhaar) ||
      (pan && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      !validPhone(mobile) ||
      address.length < 5 ||
      address.length > 500 ||
      !validMemberPhoto(photo)
    ) {
      return res.status(400).json({
        error: "Check all fields. Aadhaar must be 12 digits, PAN (if entered) must be valid, mobile must be a 10-digit Indian number and photo must be a compressed JPEG."
      });
    }

    const existing = await db.collection("members").where("email", "==", email).limit(1).get();

    if (!existing.empty) {
      return res.status(409).json({ error: "A member record already exists for this email." });
    }

    const privateData = {
      aadhaar: encryptMemberValue(aadhaar),
      pan: pan ? encryptMemberValue(pan) : null,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    };

    const id = crypto.randomUUID();

    const publicData = {
      fullName,
      role,
      dob,
      email,
      mobile,
      address,
      photo,
      status: "Pending",
      siin: "",
      rejectionReason: "",
      createdBy: req.user.uid,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    };

    const batch = db.batch();

    batch.create(db.collection("members").doc(id), publicData);
    batch.create(db.collection("memberPrivate").doc(id), privateData);

    await batch.commit();

    return res.status(201).json({
      id,
      status: "Pending",
      message: "Member added successfully."
    });

  } catch (e) {
    console.error("Create member error:", e.message);

    return res.status(500).json({
      error: e.message.includes("MEMBER_ENCRYPTION_KEY")
        ? e.message
        : "Could not create member. Please try again."
    });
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

      let aadhaarMasked = "Not available";
      let panMasked = "Not available";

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

    const lastAssigned = counterSnap.exists
      ? Number(counterSnap.data().lastAssigned || 100000)
      : 100000;

    return res.json({
      members: rows,
      nextSiin: String(lastAssigned + 1).padStart(6, "0")
    });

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

    if (!/^[0-9]{6}$/.test(siin) || Number(siin) < 100001) {
      return res.status(400).json({ error: "SIIN must be a 6-digit number starting from 100001." });
    }

    const memberRef = db.collection("members").doc(id);
    const registryRef = db.collection("siinRegistry").doc(siin);
    const counterRef = db.collection("memberCounters").doc("siin");

    await db.runTransaction(async tx => {
      const [memberSnap, registrySnap, counterSnap] = await Promise.all([
        tx.get(memberRef),
        tx.get(registryRef),
        tx.get(counterRef)
      ]);

      if (!memberSnap.exists) throw new Error("MEMBER_NOT_FOUND");

      const m = memberSnap.data();

      if (m.status !== "Pending") throw new Error("MEMBER_ALREADY_REVIEWED");
      if (registrySnap.exists) throw new Error("SIIN_ALREADY_USED");

      const lastAssigned = counterSnap.exists
        ? Number(counterSnap.data().lastAssigned || 100000)
        : 100000;

      const expectedSiin = String(lastAssigned + 1).padStart(6, "0");

      if (siin !== expectedSiin) throw new Error("SIIN_NOT_NEXT:" + expectedSiin);

      const staffRef = db.collection(staffCollection(m.role)).doc(m.email);
      const staffSnap = await tx.get(staffRef);
      const old = staffSnap.exists ? staffSnap.data() : {};

      tx.create(registryRef, {
        memberId: id,
        email: m.email,
        role: m.role,
        assignedAt: admin.firestore.FieldValue.serverTimestamp(),
        assignedBy: req.user.uid
      });

      tx.set(counterRef, {
        lastAssigned: Number(siin),
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
      });

      tx.update(memberRef, {
        status: "Approved",
        siin,
        rejectionReason: "",
        approvedAt: admin.firestore.FieldValue.serverTimestamp(),
        approvedBy: req.user.uid
      });

      if (m.role === CARE_ROLE) {
        tx.set(staffRef, {
          ...old,
          email: m.email,
          name: m.fullName,
          phone: m.mobile,
          active: true,
          trusted: false,
          linkedUid: old.linkedUid || "",
          memberId: id,
          createdAt: old.createdAt || new Date().toISOString()
        });
      } else if (m.role === "Manager") {
        tx.set(staffRef, {
          ...old,
          email: m.email,
          name: m.fullName,
          active: true,
          linkedUid: old.linkedUid || "",
          memberId: id,
          createdAt: old.createdAt || new Date().toISOString()
        });
      } else {
        tx.set(staffRef, {
          ...old,
          email: m.email,
          name: m.fullName,
          phone: m.mobile,
          status: "Active",
          linkedUid: old.linkedUid || "",
          memberId: id,
          createdAt: old.createdAt || new Date().toISOString()
        });
      }
    });

    return res.json({
      ok: true,
      siin,
      message: "Member approved and SIIN assigned."
    });

  } catch (e) {
    const nextMatch = String(e.message || "").match(/^SIIN_NOT_NEXT:(\d{6})$/);

    const msg =
      e.message === "SIIN_ALREADY_USED"
        ? "This SIIN is already assigned. Enter another unique number."
        : nextMatch
          ? "The next sequential SIIN must be " + nextMatch[1] + "."
          : e.message === "MEMBER_NOT_FOUND"
            ? "Member not found."
            : e.message === "MEMBER_ALREADY_REVIEWED"
              ? "This member has already been reviewed."
              : "Could not approve this member.";

    return res.status(400).json({ error: msg });
  }
});

// ===============================
// MEMBER REJECTION
// ===============================
app.post("/api/members/:id/reject", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80);
    const reason = cleanText(req.body?.reason, 300);

    if (reason.length < 3) {
      return res.status(400).json({ error: "Please provide a rejection reason." });
    }

    const ref = db.collection("members").doc(id);

    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) throw new Error("MEMBER_NOT_FOUND");
      if (snap.data().status !== "Pending") throw new Error("MEMBER_ALREADY_REVIEWED");

      tx.update(ref, {
        status: "Rejected",
        rejectionReason: reason,
        rejectedAt: admin.firestore.FieldValue.serverTimestamp(),
        rejectedBy: req.user.uid
      });
    });

    return res.json({ ok: true });

  } catch (e) {
    return res.status(400).json({
      error: e.message === "MEMBER_NOT_FOUND"
        ? "Member not found."
        : e.message === "MEMBER_ALREADY_REVIEWED"
          ? "This member has already been reviewed."
          : "Could not reject this member."
    });
  }
});

// ===============================
// MEMBER PRIVATE DATA
// ===============================
app.get("/api/members/:id/private", requireUser, requireAdmin, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80);
    const snap = await db.collection("memberPrivate").doc(id).get();

    if (!snap.exists) {
      return res.status(404).json({ error: "Private member data not found." });
    }

    const data = snap.data();

    return res.json({
      aadhaar: decryptMemberValue(data.aadhaar),
      pan: data.pan ? decryptMemberValue(data.pan) : ""
    });

  } catch (e) {
    console.error("Read private member data error:", e.message);
    return res.status(500).json({ error: "Could not read private member data." });
  }
});

// ===============================
// MEMBER ROLE CONSTANTS
// ===============================
const CARE_ROLE = "Customer Care Executive";

// ===============================
// MEMBER LOGIN / PROFILE HELPERS
// ===============================
function normalizeEmail(value) {
  return cleanText(value, 254).toLowerCase();
}

async function getMemberByEmail(email) {
  const snap = await db.collection("members")
    .where("email", "==", normalizeEmail(email))
    .limit(1)
    .get();

  if (snap.empty) return null;

  const doc = snap.docs[0];
  return { id: doc.id, ...doc.data() };
}

// ===============================
// MEMBER SELF PROFILE
// ===============================
app.get("/api/member/profile", requireUser, async (req, res) => {
  try {
    const email = normalizeEmail(req.user.email || "");
    const member = await getMemberByEmail(email);

    if (!member) return res.status(404).json({ error: "Member record not found." });

    return res.json(memberPublicData({ id: member.id, ...member }));

  } catch (e) {
    console.error("Member profile error:", e.message);
    return res.status(500).json({ error: "Could not load member profile." });
  }
});

// ===============================
// MEMBER STATUS
// ===============================
app.get("/api/member/status", requireUser, async (req, res) => {
  try {
    const member = await getMemberByEmail(req.user.email || "");

    if (!member) {
      return res.json({ exists: false, status: "Not Registered" });
    }

    return res.json({
      exists: true,
      status: member.status,
      siin: member.siin || "",
      role: member.role
    });

  } catch (e) {
    console.error("Member status error:", e.message);
    return res.status(500).json({ error: "Could not load member status." });
  }
});

// ===============================
// STAFF ROLE HELPERS
// ===============================
function staffCollectionForRole(role) {
  if (role === "Manager") return "managers";
  if (role === CARE_ROLE) return "careExecutives";
  return "employeesByEmail";
}

async function findStaffByEmail(email, role) {
  const snap = await db.collection(staffCollectionForRole(role))
    .doc(normalizeEmail(email))
    .get();

  if (!snap.exists) return null;

  return { id: snap.id, ...snap.data() };
}

// ===============================
// STAFF LOGIN LINKING
// ===============================
app.post("/api/staff/link", requireUser, async (req, res) => {
  try {
    const email = normalizeEmail(req.user.email || "");
    const role = cleanText(req.body?.role, 40);

    if (!["Manager", "Employee", CARE_ROLE].includes(role)) {
      return res.status(400).json({ error: "Invalid staff role." });
    }

    const member = await getMemberByEmail(email);

    if (!member || member.status !== "Approved" || member.role !== role) {
      return res.status(403).json({ error: "Your approved member account was not found." });
    }

    const ref = db.collection(staffCollectionForRole(role)).doc(email);
    const snap = await ref.get();

    if (!snap.exists) {
      return res.status(404).json({ error: "Staff record not found." });
    }

    await ref.update({
      linkedUid: req.user.uid,
      linkedAt: new Date().toISOString()
    });

    return res.json({ ok: true });

  } catch (e) {
    console.error("Staff link error:", e.message);
    return res.status(500).json({ error: "Could not link your staff account." });
  }
});

// ===============================
// STAFF AUTH CHECK
// ===============================
async function requireStaff(req, res, next) {
  try {
    const email = normalizeEmail(req.user?.email || "");
    if (!email) return res.status(403).json({ error: "Staff account required." });

    const member = await getMemberByEmail(email);

    if (!member || member.status !== "Approved") {
      return res.status(403).json({ error: "Your member account is not approved." });
    }

    const staff = await findStaffByEmail(email, member.role);

    if (!staff || staff.active !== true || staff.linkedUid !== req.user.uid) {
      return res.status(403).json({ error: "Staff account is not active or linked." });
    }

    req.staff = staff;
    req.member = member;

    next();

  } catch (e) {
    console.error("Staff verification error:", e.message);
    return res.status(403).json({ error: "Could not verify staff account." });
  }
}

// ===============================
// STAFF PROFILE
// ===============================
app.get("/api/staff/profile", requireUser, requireStaff, async (req, res) => {
  try {
    return res.json({
      id: req.staff.id,
      name: req.staff.name || req.member.fullName,
      email: req.staff.email,
      role: req.member.role,
      phone: req.staff.phone || req.member.mobile || "",
      siin: req.member.siin || ""
    });
  } catch (e) {
    console.error("Staff profile error:", e.message);
    return res.status(500).json({ error: "Could not load staff profile." });
  }
});

// ===============================
// STAFF ORDER ACCESS
// ===============================
app.get("/api/staff/orders", requireUser, requireStaff, async (req, res) => {
  try {
    const snap = await db.collection("orders")
      .orderBy("createdAt", "desc")
      .limit(300)
      .get();

    const orders = snap.docs.map(d => ({
      id: d.id,
      ...d.data()
    }));

    return res.json({ orders });

  } catch (e) {
    console.error("Staff orders error:", e.message);
    return res.status(500).json({ error: "Could not load orders." });
  }
});

// ===============================
// STAFF ORDER UPDATE
// ===============================
app.post("/api/staff/orders/:id/status", requireUser, requireStaff, async (req, res) => {
  try {
    const id = cleanText(req.params.id, 80);
    const status = cleanText(req.body?.status, 40);

    const allowed = ["New", "Processing", "Shipped", "Delivered", "Cancelled"];

    if (!allowed.includes(status)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const ref = db.collection("orders").doc(id);
    const snap = await ref.get();

    if (!snap.exists) return res.status(404).json({ error: "Order not found." });

    await ref.update({
      status,
      updatedAt: new Date().toISOString(),
      updatedBy: req.user.uid
    });

    return res.json({ ok: true });

  } catch (e) {
    console.error("Staff order update error:", e.message);
    return res.status(500).json({ error: "Could not update order." });
  }
});

// ===============================
// STAFF DASHBOARD
// ===============================
app.get("/api/staff/dashboard", requireUser, requireStaff, async (req, res) => {
  try {
    const [ordersSnap, membersSnap] = await Promise.all([
      db.collection("orders").orderBy("createdAt", "desc").limit(300).get(),
      db.collection("members").where("status", "==", "Approved").limit(300).get()
    ]);

    const orders = ordersSnap.docs.map(d => d.data());

    return res.json({
      totalOrders: orders.length,
      newOrders: orders.filter(o => o.status === "New").length,
      processingOrders: orders.filter(o => o.status === "Processing").length,
      shippedOrders: orders.filter(o => o.status === "Shipped").length,
      deliveredOrders: orders.filter(o => o.status === "Delivered").length,
      approvedMembers: membersSnap.size
    });

  } catch (e) {
    console.error("Staff dashboard error:", e.message);
    return res.status(500).json({ error: "Could not load dashboard." });
  }
});

// ===============================
// CUSTOMER CARE ROLE CONSTANTS
// ===============================
const CARE_OUTCOMES = [
  "Customer Confirmed",
  "Customer Not Interested",
  "Call Not Received",
  "Wrong Number",
  "Other"
];

// ===============================
// CUSTOMER CARE ERROR HELPERS
// ===============================
function careFail(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

function careRoute(handler) {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (e) {
      console.error("Care route error:", e.message);
      return res.status(e.status || 500).json({
        error: e.message || "Customer care request failed."
      });
    }
  };
}

async function requireCare(req, res, next) {
  try {
    if (!req.member || req.member.role !== CARE_ROLE) {
      return res.status(403).json({ error: "Customer Care Executive access required." });
    }

    next();

  } catch (e) {
    console.error("Care verification error:", e.message);
    return res.status(403).json({ error: "Could not verify Customer Care access." });
  }
}

// ===============================
// CUSTOMER CARE TASKS
// ===============================
app.get("/api/care/tasks", requireUser, requireStaff, requireCare, careRoute(async (req, res) => {
  const snap = await db.collection("careTasks")
    .where("assignedTo", "==", req.user.uid)
    .orderBy("createdAt", "desc")
    .limit(200)
    .get();

  const tasks = snap.docs.map(d => ({ id: d.id, ...d.data() }));
  res.json({ tasks });
}));

app.post("/api/care/tasks", requireUser, requireAdmin, careRoute(async (req, res) => {
  const b = req.body || {};
  const customerName = cleanText(b.customerName, 100);
  const phone = cleanText(b.phone, 10);
  const orderId = cleanText(b.orderId, 80);
  const assignedTo = cleanText(b.assignedTo, 128);

  if (customerName.length < 2 || !validPhone(phone) || !assignedTo) {
    throw careFail(400, "Check customer name, phone and assigned staff.");
  }

  const staffSnap = await db.collection("careExecutives").doc(assignedTo).get();

  if (!staffSnap.exists || staffSnap.data().active !== true) {
    throw careFail(404, "Customer Care Executive not found.");
  }

  const taskId = crypto.randomUUID();

  await db.collection("careTasks").doc(taskId).create({
    customerName,
    phone,
    orderId,
    assignedTo,
    status: "Assigned",
    outcome: "",
    remarks: "",
    hasRecording: false,
    createdAt: new Date().toISOString(),
    createdBy: req.user.uid
  });

  res.status(201).json({ ok: true, id: taskId });
}));

// ===============================
// CUSTOMER CARE TASK HELPERS
// ===============================
async function ownTask(tx, ref, me) {
  const snap = await tx.get(ref);

  if (!snap.exists) throw careFail(404, "Task not found.");

  const task = snap.data();

  if (task.assignedTo !== me.uid) {
    throw careFail(403, "This task is assigned to another staff member.");
  }

  if (["Completed", "Closed"].includes(task.status)) {
    throw careFail(409, "This task is already closed.");
  }

  return task;
}

async function prepareOrderChange(tx, task, outcome, adminUid) {
  if (outcome !== "Customer Confirmed") return () => {};
  if (!task.orderId) throw careFail(400, "This task has no linked order.");

  const orderRef = db.collection("orders").doc(task.orderId);
  const snap = await tx.get(orderRef);

  if (!snap.exists) throw careFail(404, "Linked order not found.");

  const order = snap.data();

  return () => {
    tx.update(orderRef, {
      customerConfirmed: true,
      customerConfirmedAt: new Date().toISOString(),
      customerConfirmedBy: adminUid
    });
  };
}

// ===============================
// CUSTOMER CARE RECORDING UPLOAD
// ===============================
app.post("/api/care/tasks/:id/recording", requireUser, requireStaff, requireCare, careRoute(async (req, res) => {
  const data = req.body?.audio;
  const mime = cleanText(req.body?.mime, 80);

  if (typeof data !== "string" || data.length > 900000 || !/^data:audio\/(webm|mpeg|mp4|ogg);base64,/i.test(data)) {
    throw careFail(400, "Upload a valid compressed call recording.");
  }

  const id = crypto.randomUUID();
  const raw = Buffer.from(data.split(",")[1], "base64");

  if (!raw.length || raw.length > 650000) {
    throw careFail(400, "Recording is too large.");
  }

  const ref = db.collection("callRecordings").doc(id);
  const chunks = [];

  const chunkSize = 50000;

  for (let i = 0; i < raw.length; i += chunkSize) {
    chunks.push(raw.subarray(i, i + chunkSize).toString("base64"));
  }

  const batch = db.batch();

  batch.create(ref, {
    taskId: cleanText(req.params.id, 80),
    mime: mime || "audio/webm",
    chunks: chunks.length,
    size: raw.length,
    createdAt: new Date().toISOString(),
    uploadedBy: req.user.uid
  });

  chunks.forEach((chunk, index) => {
    batch.create(ref.collection("chunks").doc(String(index)), {
      data: chunk
    });
  });

  await batch.commit();

  const taskRef = db.collection("careTasks").doc(cleanText(req.params.id, 80));

  await db.runTransaction(async tx => {
    const task = await ownTask(tx, taskRef, {
      uid: req.user.uid
    });

    if (task.hasRecording) throw careFail(409, "A recording has already been uploaded.");

    tx.update(taskRef, {
      hasRecording: true,
      recordingId: id,
      recordingUploadedAt: new Date().toISOString()
    });
  });

  res.json({ ok: true, recordingId: id });
}));

// ===============================
// CUSTOMER CARE TASK RESULT
// ===============================
app.post("/api/care/tasks/:id/result", requireUser, requireStaff, requireCare, careRoute(async (req, res) => {
  const outcome = cleanText(req.body?.outcome, 40);
  const remarks = cleanText(req.body?.remarks, 500);

  if (!CARE_OUTCOMES.includes(outcome)) {
    throw careFail(400, "Choose the call result.");
  }

  if (outcome === "Other" && remarks.length < 3) {
    throw careFail(400, "Remarks are required for Other.");
  }

  const ref = db.collection("careTasks").doc(cleanText(req.params.id, 80));

  const status = await db.runTransaction(async tx => {
    const task = await ownTask(tx, ref, {
      uid: req.user.uid
    });

    if (outcome !== "Call Not Received" && !task.hasRecording) {
      throw careFail(400, "Upload the call recording first.");
    }

    const direct = req.staff.trusted && outcome === "Customer Confirmed";

    const apply = direct
      ? await prepareOrderChange(tx, task, outcome, req.user.uid)
      : () => {};

    apply();

    const next = direct ? "Completed" : "Submitted";

    tx.update(ref, {
      status: next,
      outcome,
      remarks,
      direct,
      submittedAt: new Date().toISOString()
    });

    return next;
  });

  res.json({ ok: true, status });
}));

// ===============================
// CUSTOMER CARE TASK REVIEW
// ===============================
app.post("/api/care/tasks/:id/review", requireUser, requireAdmin, careRoute(async (req, res) => {
  const decision = cleanText(req.body?.decision, 10);
  const note = cleanText(req.body?.note, 300);

  if (!["approve", "return", "close"].includes(decision)) {
    throw careFail(400, "Invalid decision.");
  }

  const ref = db.collection("careTasks").doc(cleanText(req.params.id, 80));

  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);

    if (!snap.exists) throw careFail(404, "Task not found.");

    const task = snap.data();

    if (decision !== "close" && task.status !== "Submitted") {
      throw careFail(409, "This task is not waiting for verification.");
    }

    if (task.status === "Completed") {
      throw careFail(409, "This task is already completed.");
    }

    const apply = decision === "approve"
      ? await prepareOrderChange(tx, task, task.outcome, req.user.uid)
      : () => {};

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

// ===============================
// CUSTOMER CARE RECORDING READ
// ===============================
app.get("/api/care/tasks/:id/recording", requireUser, requireAdmin, careRoute(async (req, res) => {
  const task = await db.collection("careTasks")
    .doc(cleanText(req.params.id, 80))
    .get();

  if (!task.exists || !task.data().hasRecording) {
    throw careFail(404, "Recording not found.");
  }

  const rec = db.collection("callRecordings").doc(task.data().recordingId);
  const meta = await rec.get();

  if (!meta.exists) throw careFail(404, "Recording not found.");

  const parts = [];

  for (let i = 0; i < meta.data().chunks; i++) {
    const part = await rec.collection("chunks").doc(String(i)).get();
    parts.push(Buffer.from(part.data().data, "base64"));
  }

  res.setHeader("Content-Type", meta.data().mime || "audio/webm");
  res.setHeader("Cache-Control", "no-store");
  res.send(Buffer.concat(parts));
}));

// ===============================
// VERIFY PAID ORDER
// ===============================
async function confirmPaidOrder(orderId) {
  if (typeof orderId !== "string" || !/^SI[0-9A-F]{32}$/.test(orderId)) return false;

  const ref = db.collection("orders").doc(orderId);
  const snap = await ref.get();

  if (!snap.exists) return false;

  const order = snap.data();

  if (order.payment !== "Cashfree" || order.paymentStatus === "Verified") return false;

  const [cfOrder, payments] = await Promise.all([
    cashfreeRequest("/orders/" + encodeURIComponent(orderId)),
    cashfreeRequest("/orders/" + encodeURIComponent(orderId) + "/payments")
  ]);

  const successful = Array.isArray(payments) && payments.some(p =>
    p &&
    p.cf_payment_status === "SUCCESS" &&
    Number(p.order_amount) === Number(order.total) &&
    p.payment_currency === "INR"
  );

  if (
    cfOrder.order_status !== "PAID" ||
    !successful ||
    Number(cfOrder.order_amount) !== Number(order.total) ||
    cfOrder.order_currency !== "INR"
  ) {
    return false;
  }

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
app.get("/health", (_req, res) => res.json({
  ok: true,
  service: "sudip-industry-payments"
}));

const INDEX_FILE = path.join(__dirname, "index.html");

app.get("/", (_req, res) => {
  if (!fs.existsSync(INDEX_FILE)) {
    return res.status(404).send("index.html not found. Please check your GitHub repository.");
  }

  res.sendFile(INDEX_FILE);
});

app.get("/index.html", (_req, res) => res.sendFile(INDEX_FILE));

app.get("/panel", (req, res) => {
  if (req.path.endsWith("/")) return res.redirect(301, "/panel");
  res.sendFile(INDEX_FILE);
});

for (const name of [
  "manifest.webmanifest",
  "icon-192.png",
  "icon-512.png",
  "icon-maskable-512.png"
]) {
  app.get("/" + name, (_req, res) => {
    if (name.endsWith(".webmanifest")) res.type("application/manifest+json");
    res.sendFile(path.join(__dirname, name));
  });
}

app.get("/.well-known/assetlinks.json", (_req, res) => {
  const file = path.join(__dirname, "assetlinks.json");

  if (!fs.existsSync(file)) {
    return res.status(404).json({ error: "assetlinks.json not added yet." });
  }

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

    if (
      name.length < 2 ||
      !validPhone(phone) ||
      address.length < 5 ||
      !/^\d{6}$/.test(pin)
    ) {
      return res.status(400).json({
        error: "Please check your name, phone, address and PIN code."
      });
    }

    if (!Array.isArray(items) || items.length < 1 || items.length > 50) {
      return res.status(400).json({ error: "Your cart is empty or invalid." });
    }

    const cleanItems = [];
    let total = 0;

    for (const item of items) {
      const productId = cleanText(item?.id, 100);
      const qty = Number(item?.qty);

      if (!productId || !Number.isInteger(qty) || qty < 1 || qty > 100) {
        return res.status(400).json({ error: "An item in your cart is invalid." });
      }

      const productSnap = await db.collection("products").doc(productId).get();

      if (!productSnap.exists) {
        return res.status(400).json({ error: "A product in your cart is no longer available." });
      }

      const product = productSnap.data();
      const price = Number(product.price);
      const stock = Number(product.stock);

      if (
        product.sample ||
        !Number.isFinite(price) ||
        price < 0 ||
        (Number.isFinite(stock) && stock < qty)
      ) {
        return res.status(400).json({
          error: "A product is unavailable or has insufficient stock."
        });
      }

      const line = {
        id: productId,
        name: cleanText(product.name, 120),
        price,
        qty
      };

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
      name,
      phone,
      address,
      pin,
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
        headers: {
          "x-idempotency-key": crypto.randomUUID()
        },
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

      if (!cfOrder.payment_session_id) {
        throw new Error("Cashfree did not return a payment session.");
      }

      await db.collection("orders").doc(orderId).update({
        cashfreePaymentSessionId: cfOrder.payment_session_id
      });

      return res.json({
        orderId,
        paymentSessionId: cfOrder.payment_session_id
      });

    } catch (err) {
      await db.collection("orders").doc(orderId).update({
        paymentStatus: "Failed",
        cashfreeError: cleanText(err.message, 200)
      }).catch(() => {});

      throw err;
    }

  } catch (err) {
    console.error("Create order error:", err.message);

    return res.status(400).json({
      error: err.message || "Unable to start payment. Please try again."
    });
  }
});

app.post("/api/payments/verify", requireUser, async (req, res) => {
  try {
    const orderId = cleanText(req.body?.orderId, 40);

    if (!/^SI[0-9A-F]{32}$/.test(orderId)) {
      return res.status(400).json({ error: "Invalid order ID." });
    }

    const ref = db.collection("orders").doc(orderId);
    const snap = await ref.get();

    if (!snap.exists || snap.data().ownerId !== req.user.uid) {
      return res.status(404).json({ error: "Order not found." });
    }

    await confirmPaidOrder(orderId);

    const fresh = await ref.get();
    const data = fresh.data();

    return res.json({
      orderId,
      paymentStatus: data.paymentStatus,
      orderStatus: data.status
    });

  } catch (err) {
    console.error("Verify payment error:", err.message);

    return res.status(502).json({
      error: "Payment confirmation is still pending. Please refresh My Orders shortly."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("SUDIP INDUSTRY server listening on port", PORT);
  console.log("Website URL:", SITE_URL);
});