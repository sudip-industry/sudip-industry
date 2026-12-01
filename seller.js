// SUDIP INDUSTRY Seller Portal: registration, documents, Admin verification, Seller ID, products.
// All seller* collections (sellers, sellerProducts, sellerProductImages and the others) are server-only:
// Firestore rules deny them to browsers by default.
const fs = require("fs");
const path = require("path");

const AGREEMENT_VERSION = "draft-0.1";
const EDITABLE = ["Draft", "Documents Required", "Rejected"];
const FILE_MAX = 3 * 1024 * 1024, CHUNK = 900 * 1024;
const DOC_KEYS = ["panCard", "idProof", "bankProof", "gstCert", "udyamCert", "licence1", "licence2", "other"];
const FIELDS = {
  fullName: 80, mobile: 10,
  legalName: 100, dob: 10, applicantType: 40,
  businessName: 100, storeName: 80, businessType: 60, businessCategory: 80, businessDescription: 600, businessStart: 10, businessPhone: 10, businessEmail: 120, businessAddress: 300, state: 60, district: 60, city: 60, pinCode: 6,
  hasGstin: 3, gstin: 15, gstEnrolment: 20, hasUdyam: 3, udyam: 19,
  accountHolder: 100, bankName: 80, ifsc: 11, branch: 80,
  pickupAddress: 300, pickupState: 60, pickupDistrict: 60, pickupCity: 60, pickupPin: 6, contactPerson: 80, contactPhone: 10,
  mainCategory: 80, otherCategories: 200, productTypes: 200, brands: 200, productDescription: 600, sourcing: 300, licences: 300,
  deliveryService: 80, deliveryMethod: 80, servicePins: 1500, deliveryTime: 80, deliveryCharge: 8, returnPickup: 3, sellerContact: 120
};
const REQUIRED = {
  1: ["fullName", "mobile"],
  2: ["legalName", "applicantType"],
  3: ["businessName", "storeName", "businessType", "businessCategory", "businessDescription", "businessPhone", "businessEmail", "businessAddress", "state", "district", "city", "pinCode"],
  4: ["hasGstin", "hasUdyam"],
  5: ["accountHolder", "bankName", "ifsc", "branch"],
  6: ["pickupAddress", "pickupState", "pickupDistrict", "pickupCity", "pickupPin", "contactPerson", "contactPhone"],
  7: ["mainCategory", "productTypes", "productDescription"],
  8: ["deliveryMethod", "servicePins", "deliveryTime", "deliveryCharge", "returnPickup", "sellerContact"]
};

module.exports = function registerSellerPortal(app, { express, db, crypto, requireUser, requireAdmin }) {
  const fail = (status, message, extra) => Object.assign(new Error(message), { status, extra });
  const clean = (v, max) => typeof v === "string" ? v.trim().slice(0, max) : "";
  const now = () => new Date().toISOString();
  const key = () => {
    const raw = String(process.env.MEMBER_ENCRYPTION_KEY || "").trim();
    if (!/^[a-fA-F0-9]{64}$/.test(raw)) throw new Error("MEMBER_ENCRYPTION_KEY is not configured correctly.");
    return Buffer.from(raw, "hex");
  };
  const seal = buf => {
    const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", key(), iv);
    const data = Buffer.concat([c.update(buf), c.final()]);
    return { iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), data };
  };
  const open = (data, iv, tag) => {
    const d = crypto.createDecipheriv("aes-256-gcm", key(), Buffer.from(iv, "base64"));
    d.setAuthTag(Buffer.from(tag, "base64"));
    return Buffer.concat([d.update(data), d.final()]);
  };
  const sealText = v => { const s = seal(Buffer.from(v, "utf8")); return { iv: s.iv, tag: s.tag, data: s.data.toString("base64") }; };
  const openText = v => open(Buffer.from(v.data, "base64"), v.iv, v.tag).toString("utf8");
  const fingerprint = v => crypto.createHmac("sha256", key()).update(v).digest("hex");

  const hits = new Map();
  const limit = (req, res, next) => {
    const t = Date.now(), k = req.user.uid;
    const list = (hits.get(k) || []).filter(x => t - x < 60000);
    if (list.length >= 90) return res.status(429).json({ error: "Too many requests. Please wait a minute." });
    list.push(t); hits.set(k, list);
    if (hits.size > 5000) hits.clear();
    next();
  };
  const route = fn => async (req, res) => {
    try { await fn(req, res); }
    catch (e) {
      if (!e.status) console.error("Seller portal error:", e.message);
      res.status(e.status || 500).json({ error: e.status ? e.message : "Seller request failed. Please try again.", ...(e.extra || {}) });
    }
  };
  const seller = [requireUser, limit];
  const boss = [requireUser, requireAdmin];
  const ref = id => db.collection("sellers").doc(id);
  const validId = id => { if (!/^[A-Za-z0-9_-]{1,128}$/.test(String(id))) throw fail(400, "Invalid seller."); return id; };
  const blank = req => ({ status: "Draft", email: String(req.user.email || "").toLowerCase(), data: {}, docs: {}, history: [], createdAt: now() });
  const addHistory = (s, text) => [...(s.history || []), { at: now(), text }].slice(-50);
  const publicView = s => ({
    status: s.status, email: s.email, sellerId: s.sellerId || "", data: s.data || {},
    panMasked: s.panLast4 ? "XXXXXX" + s.panLast4 : "", accountMasked: s.accountLast4 ? "XXXXXXXX" + s.accountLast4 : "",
    docs: Object.fromEntries(Object.entries(s.docs || {}).map(([k, d]) => [k, { name: d.name, size: d.size, status: d.status, reason: d.reason || "" }])),
    message: s.message || "", history: s.history || [], eligibility: s.eligibility || null, agreement: s.agreement || null, appeal: s.appeal || null,
    addedWithoutDocs: !!s.addedWithoutDocs
  });
  const audit = (req, sellerUid, action, detail = "") =>
    db.collection("sellerAudit").doc(Date.now() + "_" + crypto.randomBytes(6).toString("hex")).set({ sellerUid, action, detail: String(detail).slice(0, 500), by: req.user.uid, byEmail: String(req.user.email || ""), at: now() });

  // Initialize the Admin Firebase account as the first seller (run once after deployment).
  app.post("/api/seller/admin/initialize-own", ...boss, route(async (req, res) => {
    const uid = req.user.uid, firstSellerId = "SUDIP-SELLER-000001";
    const result = await db.runTransaction(async tx => {
      const ownRef = ref(uid), counterRef = db.collection("sellerCounters").doc("main");
      const ownSnap = await tx.get(ownRef), counterSnap = await tx.get(counterRef);
      const firstIdSnap = await tx.get(db.collection("sellers").where("sellerId", "==", firstSellerId));
      const collision = firstIdSnap.docs.find(d => d.id !== uid);
      if (collision) throw fail(409, "Seller ID SUDIP-SELLER-000001 is already assigned to another account.");
      const old = ownSnap.exists ? ownSnap.data() : blank(req);
      if (old.sellerId && old.sellerId !== firstSellerId) throw fail(409, "This Admin account already has a different Seller ID.");
      const next = { ...old, email: String(req.user.email || old.email || "").toLowerCase(), status: "Approved", sellerId: firstSellerId,
        data: { ...(old.data || {}) }, updatedAt: now(), history: addHistory(old, "Admin account initialized as first seller") };
      tx.set(ownRef, next);
      tx.set(counterRef, { last: Math.max(1, Number(counterSnap.exists ? counterSnap.data().last : 0) || 0) }, { merge: true });
      return next;
    });
    await audit(req, uid, "Initialized Admin as first seller", result.sellerId);
    res.json({ ok: true, application: publicView(result), nextSellerId: "SUDIP-SELLER-000002" });
  }));

  // Save the Admin seller's real Shiprocket pickup address.
  app.post("/api/seller/admin/own-pickup", ...boss, route(async (req, res) => {
    const fields = {
      pickupAddress: clean(req.body?.pickupAddress, 300),
      pickupState: clean(req.body?.pickupState, 60),
      pickupDistrict: clean(req.body?.pickupDistrict, 60),
      pickupCity: clean(req.body?.pickupCity, 60),
      pickupPin: clean(req.body?.pickupPin, 6),
      contactPerson: clean(req.body?.contactPerson, 80),
      contactPhone: clean(req.body?.contactPhone, 10),
      businessEmail: clean(req.body?.businessEmail, 120).toLowerCase()
    };
    if (!fields.pickupAddress || !fields.pickupState || !fields.pickupDistrict || !fields.pickupCity ||
        !/^[1-9][0-9]{5}$/.test(fields.pickupPin) || !fields.contactPerson ||
        !/^[6-9][0-9]{9}$/.test(fields.contactPhone)) {
      throw fail(400, "Enter a complete pickup address, valid 6-digit PIN and valid Indian mobile number.");
    }
    const uid = req.user.uid;
    const result = await db.runTransaction(async tx => {
      const ownRef = ref(uid), snap = await tx.get(ownRef);
      const s = snap.exists ? snap.data() : blank(req);
      if (s.sellerId !== "SUDIP-SELLER-000001") throw fail(409, "Initialize the Admin account as the first seller first.");
      const next = { ...s, status: "Approved", data: { ...(s.data || {}), ...fields }, updatedAt: now(),
        history: addHistory(s, "Admin Shiprocket pickup address updated") };
      tx.set(ownRef, next);
      return next;
    });
    await audit(req, uid, "Updated Admin seller pickup address", fields.pickupPin);
    res.json({ ok: true, application: publicView(result) });
  }));

  function problems(s) {
    const d = s.data || {}, out = [], add = (step, field, text) => out.push({ step, field, text });
    for (const [step, list] of Object.entries(REQUIRED)) for (const f of list) if (!d[f]) add(Number(step), f, "required");
    const phone = v => /^[6-9][0-9]{9}$/.test(v), pin = v => /^[1-9][0-9]{5}$/.test(v);
    for (const [step, f] of [[1, "mobile"], [3, "businessPhone"], [6, "contactPhone"]]) if (d[f] && !phone(d[f])) add(step, f, "invalid mobile number");
    for (const [step, f] of [[3, "pinCode"], [6, "pickupPin"]]) if (d[f] && !pin(d[f])) add(step, f, "invalid PIN code");
    if (d.businessEmail && !/^\S+@\S+\.\S+$/.test(d.businessEmail)) add(3, "businessEmail", "invalid email");
    if (!s.pan) add(2, "pan", "valid PAN required");
    if (!s.account) add(5, "account", "valid bank account number required");
    if (d.ifsc && !/^[A-Z]{4}0[A-Z0-9]{6}$/.test(d.ifsc)) add(5, "ifsc", "invalid IFSC");
    if (d.hasGstin === "Yes") {
      if (!/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z]$/.test(d.gstin || "")) add(4, "gstin", "invalid GSTIN");
      else if (s.pan && s.gstinPanMatch === false) add(4, "gstin", "GSTIN does not match your PAN");
    }
    if (d.hasUdyam === "Yes" && !/^UDYAM-[A-Z]{2}-[0-9]{2}-[0-9]{7}$/.test(d.udyam || "")) add(4, "udyam", "invalid UDYAM number");
    if (d.deliveryCharge && !(Number(d.deliveryCharge) >= 0 && Number(d.deliveryCharge) <= 10000)) add(8, "deliveryCharge", "invalid delivery charge");
    const need = [["panCard", 2], ["idProof", 2], ["bankProof", 5]];
    if (d.hasGstin === "Yes") need.push(["gstCert", 4]);
    if (d.hasUdyam === "Yes") need.push(["udyamCert", 4]);
    for (const [k, step] of need) if (!s.docs?.[k]) add(step, k, "document required");
    for (const [k, doc] of Object.entries(s.docs || {})) if (doc.status === "Rejected") add(9, k, "upload this rejected document again");
    return out;
  }

  const page = path.join(__dirname, "seller.html");
  app.get("/seller", (_req, res) => {
    if (!fs.existsSync(page)) return res.status(404).send("seller.html not found. Please check your GitHub repository.");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.sendFile(page);
  });

  const emailOk = v => /^[^\s@\/]+@[^\s@\/]+\.[^\s@\/]+$/.test(v);
  const inviteRef = email => db.collection("sellerInvites").doc(email);
  const usableInvite = (invite, uid, s) => invite && invite.active === true && (!invite.linkedUid || invite.linkedUid === uid) && !["Approved", "Suspended"].includes(s.status);

  app.get("/api/seller/me", ...seller, route(async (req, res) => {
    const snap = await ref(req.user.uid).get(), s = snap.exists ? snap.data() : blank(req);
    const email = String(req.user.email || "").toLowerCase();
    const found = emailOk(email) ? await inviteRef(email).get() : null;
    const invite = found?.exists && usableInvite(found.data(), req.user.uid, s) ? { needsVerification: !req.user.email_verified } : null;
    res.json({ application: publicView(s), invite });
  }));

  // A seller added by an Admin accepts the agreement and is approved without uploading documents.
  app.post("/api/seller/activate", ...seller, route(async (req, res) => {
    if (!req.user.email_verified) throw fail(403, "Verify your email address first.");
    if (req.body?.accept !== true || req.body?.declare !== true) throw fail(400, "Accept the agreement and the legal declaration.");
    const email = String(req.user.email || "").toLowerCase();
    if (!emailOk(email)) throw fail(403, "No seller invitation for this account.");
    const out = await db.runTransaction(async tx => {
      const found = await tx.get(inviteRef(email)), snap = await tx.get(ref(req.user.uid));
      const s = snap.exists ? snap.data() : blank(req), invite = found.exists ? found.data() : null;
      if (!usableInvite(invite, req.user.uid, s)) throw fail(403, "No seller invitation for this account.");
      let sellerId = s.sellerId || "";
      if (!sellerId) {
        const counter = db.collection("sellerCounters").doc("main"), c = await tx.get(counter);
        const n = Math.max(1, Number(c.exists ? c.data().last : 0) || 0) + 1;
        tx.set(counter, { last: n });
        sellerId = "SUDIP-SELLER-" + String(n).padStart(6, "0");
      }
      const next = { ...s, email, status: "Approved", sellerId, message: "", addedWithoutDocs: true, updatedAt: now(),
        eligibility: { type: "Added by Admin without documents", scope: invite.scope, state: s.data?.state || "", note: "Confirmed by " + invite.invitedByEmail, verifiedAt: invite.createdAt },
        agreement: { version: AGREEMENT_VERSION, acceptedAt: now(), uid: req.user.uid },
        history: addHistory(s, "Approved (added by Admin without documents)") };
      tx.set(ref(req.user.uid), next);
      tx.set(inviteRef(email), { ...invite, active: false, linkedUid: req.user.uid, usedAt: now() });
      return next;
    });
    await audit(req, req.user.uid, "Activated Admin seller invitation", email);
    res.json({ application: publicView(out) });
  }));

  app.get("/api/seller/invites", ...boss, route(async (_req, res) => {
    const snap = await db.collection("sellerInvites").get();
    res.json({ invites: snap.docs.map(d => d.data()).filter(x => x.active === true).map(x => ({ email: x.email, scope: x.scope, invitedByEmail: x.invitedByEmail, createdAt: x.createdAt })).sort((a, b) => b.createdAt.localeCompare(a.createdAt)) });
  }));

  app.post("/api/seller/invites", ...boss, route(async (req, res) => {
    const email = clean(req.body?.email, 160).toLowerCase();
    if (!emailOk(email)) throw fail(400, "Enter a valid email address.");
    if (req.body?.confirmed !== true) throw fail(400, "Confirm that you verified this seller is eligible to sell.");
    const existing = (await db.collection("sellers").where("email", "==", email).get()).docs.map(d => d.data());
    if (existing.some(s => s.status === "Approved")) throw fail(409, "This email is already an approved seller.");
    if (existing.some(s => s.status === "Suspended")) throw fail(409, "This seller is suspended. Use Reactivate instead.");
    const old = await inviteRef(email).get();
    if (old.exists && old.data().active === true) throw fail(409, "This email is already added and waiting.");
    await inviteRef(email).set({ email, active: true, linkedUid: "", scope: req.body?.scope === "All India" ? "All India" : "Own state only", invitedByEmail: String(req.user.email || "").toLowerCase(), createdAt: now() });
    await audit(req, email, "Added seller by email", email);
    res.json({ ok: true });
  }));

  app.post("/api/seller/invites/cancel", ...boss, route(async (req, res) => {
    const email = clean(req.body?.email, 160).toLowerCase();
    const found = emailOk(email) ? await inviteRef(email).get() : null;
    if (!found?.exists || found.data().active !== true) throw fail(404, "Invitation not found.");
    await inviteRef(email).set({ ...found.data(), active: false, cancelledAt: now() });
    await audit(req, email, "Cancelled seller invitation", email);
    res.json({ ok: true });
  }));

  // Approved sellers can maintain their own Shiprocket pickup address.
  app.post("/api/seller/pickup-address", ...seller, route(async (req, res) => {
    const fields = {
      pickupAddress: clean(req.body?.pickupAddress, 300),
      pickupState: clean(req.body?.pickupState, 60),
      pickupDistrict: clean(req.body?.pickupDistrict, 60),
      pickupCity: clean(req.body?.pickupCity, 60),
      pickupPin: clean(req.body?.pickupPin, 6),
      contactPerson: clean(req.body?.contactPerson, 80),
      contactPhone: clean(req.body?.contactPhone, 10)
    };
    if (!fields.pickupAddress || !fields.pickupState || !fields.pickupDistrict || !fields.pickupCity ||
        !/^[1-9][0-9]{5}$/.test(fields.pickupPin) || !fields.contactPerson ||
        !/^[6-9][0-9]{9}$/.test(fields.contactPhone)) {
      throw fail(400, "Enter a complete pickup address, valid 6-digit PIN and valid Indian mobile number.");
    }
    const uid = req.user.uid;
    const result = await db.runTransaction(async tx => {
      const ownRef = ref(uid), snap = await tx.get(ownRef);
      if (!snap.exists) throw fail(404, "Seller profile not found.");
      const s = snap.data();
      if (s.status !== "Approved") throw fail(403, "Only approved sellers can update pickup address.");
      const next = {
        ...s,
        data: { ...(s.data || {}), ...fields },
        updatedAt: now(),
        history: addHistory(s, "Seller Shiprocket pickup address updated")
      };
      tx.set(ownRef, next);
      return next;
    });
    await audit(req, uid, "Updated seller pickup address", fields.pickupPin);
    res.json({ ok: true, application: publicView(result) });
  }));

  app.post("/api/seller/save", ...seller, route(async (req, res) => {
    const input = req.body?.fields || {};
    const out = await db.runTransaction(async tx => {
      const snap = await tx.get(ref(req.user.uid)), s = snap.exists ? snap.data() : blank(req);
      if (!EDITABLE.includes(s.status)) throw fail(409, "Your application is " + s.status + " and cannot be edited now.");
      const data = { ...s.data }, docs = { ...s.docs }, changed = new Set();
      for (const [f, max] of Object.entries(FIELDS)) if (typeof input[f] === "string") {
        let v = clean(input[f], max);
        if (["gstin", "udyam", "ifsc", "gstEnrolment"].includes(f)) v = v.toUpperCase();
        if (v !== (data[f] || "")) changed.add(f);
        data[f] = v;
      }
      const next = { ...s, data, docs, updatedAt: now() };
      const pan = clean(input.pan, 10).toUpperCase(), account = clean(input.account, 18);
      if (pan) {
        if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) throw fail(400, "Invalid PAN number.");
        Object.assign(next, { pan: sealText(pan), panLast4: pan.slice(-4), panHash: fingerprint(pan) }); changed.add("pan");
      }
      if (account) {
        if (!/^[0-9]{9,18}$/.test(account)) throw fail(400, "Bank account number must be 9 to 18 digits.");
        if (account !== clean(input.accountConfirm, 18)) throw fail(400, "Bank account numbers do not match.");
        Object.assign(next, { account: sealText(account), accountLast4: account.slice(-4) }); changed.add("account");
      }
      next.gstinPanMatch = data.gstin && next.pan ? data.gstin.slice(2, 12) === openText(next.pan) : null;
      // A document approved earlier must be checked again if the details it proves have changed.
      for (const [doc, fields] of [["panCard", ["pan", "legalName"]], ["bankProof", ["account", "ifsc", "accountHolder"]], ["gstCert", ["gstin"]], ["udyamCert", ["udyam"]]])
        if (docs[doc]?.status === "Approved" && fields.some(f => changed.has(f))) docs[doc] = { ...docs[doc], status: "Pending" };
      tx.set(ref(req.user.uid), next);
      return next;
    });
    res.json({ application: publicView(out) });
  }));

  async function removeFile(id) {
    const file = db.collection("sellerFiles").doc(id), meta = await file.get();
    if (!meta.exists) return;
    for (let i = 0; i < meta.data().chunks; i++) await file.collection("chunks").doc(String(i)).delete();
    await file.delete();
  }
  const sniff = b => b.subarray(0, 4).toString() === "%PDF" ? "application/pdf"
    : b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff ? "image/jpeg"
    : b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) ? "image/png" : "";

  app.post("/api/seller/doc/:key", ...seller, express.raw({ type: "application/octet-stream", limit: FILE_MAX }), route(async (req, res) => {
    const k = req.params.key, buf = req.body;
    if (!DOC_KEYS.includes(k)) throw fail(400, "Unknown document.");
    if (!Buffer.isBuffer(buf) || buf.length < 100 || buf.length > FILE_MAX) throw fail(400, "File must be smaller than 3 MB.");
    const type = sniff(buf);
    if (!type) throw fail(400, "Only JPG, PNG or PDF files are allowed.");
    const check = s => { if (!EDITABLE.includes(s.status)) throw fail(409, "Documents cannot be changed while the application is " + s.status + "."); };
    const first = await ref(req.user.uid).get();
    check(first.exists ? first.data() : blank(req));
    const fileId = req.user.uid + "_" + k + "_" + crypto.randomBytes(8).toString("hex");
    const sealed = seal(buf), file = db.collection("sellerFiles").doc(fileId), chunks = Math.ceil(sealed.data.length / CHUNK);
    await file.set({ sellerUid: req.user.uid, type, chunks, iv: sealed.iv, tag: sealed.tag, uploadedAt: now() });
    for (let i = 0; i < chunks; i++) await file.collection("chunks").doc(String(i)).set({ data: sealed.data.subarray(i * CHUNK, (i + 1) * CHUNK) });
    let old = "", result;
    try {
      result = await db.runTransaction(async tx => {
        const snap = await tx.get(ref(req.user.uid)), s = snap.exists ? snap.data() : blank(req);
        check(s);
        old = s.docs?.[k]?.fileId || "";
        const next = { ...s, docs: { ...s.docs, [k]: { fileId, type, size: buf.length, name: clean(String(req.query.name || k), 80), status: "Pending", reason: "" } }, updatedAt: now() };
        tx.set(ref(req.user.uid), next);
        return next;
      });
    } catch (e) { await removeFile(fileId); throw e; }
    if (old) await removeFile(old);
    res.json({ application: publicView(result) });
  }));

  app.post("/api/seller/submit", ...seller, route(async (req, res) => {
    if (!req.user.email_verified) throw fail(403, "Verify your email address before submitting.");
    if (req.body?.accept !== true || req.body?.declare !== true) throw fail(400, "Accept the agreement and the legal declaration.");
    const out = await db.runTransaction(async tx => {
      const snap = await tx.get(ref(req.user.uid));
      if (!snap.exists) throw fail(400, "Fill in the application first.");
      const s = snap.data();
      if (!EDITABLE.includes(s.status)) throw fail(409, "Application already " + s.status + ".");
      const list = problems(s);
      if (list.length) throw fail(400, "Please complete the missing details.", { problems: list });
      const next = { ...s, status: "Submitted", message: "", submittedAt: now(), agreement: { version: AGREEMENT_VERSION, acceptedAt: now(), uid: req.user.uid }, history: addHistory(s, "Application submitted") };
      tx.set(ref(req.user.uid), next);
      return next;
    });
    res.json({ application: publicView(out) });
  }));

  app.post("/api/seller/appeal", ...seller, route(async (req, res) => {
    const text = clean(req.body?.text, 800);
    if (text.length < 10) throw fail(400, "Write your explanation (at least 10 characters).");
    const snap = await ref(req.user.uid).get();
    if (!snap.exists || snap.data().status !== "Suspended") throw fail(409, "Appeal is available only for a suspended application.");
    const s = snap.data(), next = { appeal: { text, at: now() }, history: addHistory(s, "Appeal sent") };
    await ref(req.user.uid).update(next);
    res.json({ application: publicView({ ...s, ...next }) });
  }));

  app.get("/api/seller/admin/list", ...boss, route(async (_req, res) => {
    const snap = await db.collection("sellers").get();
    res.json({ sellers: snap.docs.map(d => { const s = d.data(); return { id: d.id, status: s.status, sellerId: s.sellerId || "", name: s.data?.fullName || "", store: s.data?.storeName || "", email: s.email, appeal: !!s.appeal, updatedAt: s.submittedAt || s.updatedAt || s.createdAt || "" }; }) });
  }));

  app.get("/api/seller/admin/:id", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), snap = await ref(id).get();
    if (!snap.exists) throw fail(404, "Seller not found.");
    const s = snap.data(), warnings = [];
    const all = (await db.collection("sellers").get()).docs.filter(d => d.id !== id).map(d => d.data());
    if (s.panHash && all.some(x => x.panHash === s.panHash)) warnings.push("Same PAN is used in another application.");
    if (s.data?.mobile && all.some(x => x.data?.mobile === s.data.mobile)) warnings.push("Same mobile number is used in another application.");
    if (s.gstinPanMatch === false) warnings.push("GSTIN does not match the PAN.");
    if (s.addedWithoutDocs) warnings.push("Added by Admin without documents.");
    const log = await db.collection("sellerAudit").where("sellerUid", "==", id).get();
    res.json({ application: publicView(s), notes: s.notes || [], warnings, missing: s.addedWithoutDocs ? [] : problems(s), audit: log.docs.map(d => d.data()).sort((a, b) => b.at.localeCompare(a.at)).slice(0, 50) });
  }));

  app.get("/api/seller/admin/:id/reveal", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), snap = await ref(id).get();
    if (!snap.exists) throw fail(404, "Seller not found.");
    const s = snap.data();
    await audit(req, id, "Viewed full PAN and bank account");
    res.setHeader("Cache-Control", "no-store");
    res.json({ pan: s.pan ? openText(s.pan) : "", account: s.account ? openText(s.account) : "" });
  }));

  app.get("/api/seller/admin/:id/doc/:key", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), k = req.params.key, snap = await ref(id).get();
    const doc = snap.exists && DOC_KEYS.includes(k) ? snap.data().docs?.[k] : null;
    if (!doc) throw fail(404, "Document not found.");
    const file = db.collection("sellerFiles").doc(doc.fileId), meta = await file.get();
    if (!meta.exists) throw fail(404, "Document not found.");
    const parts = [];
    for (let i = 0; i < meta.data().chunks; i++) parts.push(Buffer.from((await file.collection("chunks").doc(String(i)).get()).data().data));
    const plain = open(Buffer.concat(parts), meta.data().iv, meta.data().tag);
    await audit(req, id, "Viewed document", k);
    res.setHeader("Content-Type", meta.data().type);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(plain);
  }));

  app.post("/api/seller/admin/:id/doc/:key", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), k = req.params.key, ok = req.body?.decision === "approve", reason = clean(req.body?.reason, 300);
    if (!ok && (req.body?.decision !== "reject" || reason.length < 3)) throw fail(400, "Give a reason for rejection.");
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref(id)), s = snap.data();
      if (!snap.exists || !DOC_KEYS.includes(k) || !s.docs?.[k]) throw fail(404, "Document not found.");
      if (!["Submitted", "Under Review"].includes(s.status)) throw fail(409, "Documents can be checked only while the application is under review.");
      tx.update(ref(id), { docs: { ...s.docs, [k]: { ...s.docs[k], status: ok ? "Approved" : "Rejected", reason: ok ? "" : reason } }, status: "Under Review" });
    });
    await audit(req, id, ok ? "Approved document" : "Rejected document", k + " " + reason);
    res.json({ ok: true });
  }));

  app.post("/api/seller/admin/:id/action", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), action = clean(req.body?.action, 20), reason = clean(req.body?.reason, 500);
    const rules = { review: ["Submitted"], request: ["Submitted", "Under Review"], reject: ["Submitted", "Under Review"], approve: ["Submitted", "Under Review"],
      suspend: ["Submitted", "Under Review", "Documents Required", "Approved"], reactivate: ["Suspended"], recheck: ["Approved", "Rejected"], note: null };
    if (!(action in rules)) throw fail(400, "Invalid action.");
    if (["request", "reject", "suspend", "recheck", "note"].includes(action) && reason.length < 3) throw fail(400, "Write a reason or note.");
    const status = await db.runTransaction(async tx => {
      const snap = await tx.get(ref(id));
      if (!snap.exists) throw fail(404, "Seller not found.");
      const s = snap.data();
      if (action === "note") { tx.update(ref(id), { notes: [...(s.notes || []), { at: now(), text: reason }].slice(-50) }); return s.status; }
      if (!rules[action].includes(s.status)) throw fail(409, "Not possible while the application is " + s.status + ".");
      const u = {};
      if (action === "review" || action === "recheck") u.status = "Under Review";
      if (action === "request") Object.assign(u, { status: "Documents Required", addedWithoutDocs: false });
      if (action === "reject") u.status = "Rejected";
      if (action === "suspend") Object.assign(u, { status: "Suspended", previousStatus: s.status });
      if (action === "reactivate") Object.assign(u, { status: s.previousStatus || "Under Review", appeal: null });
      if (action === "approve") {
        const skip = s.addedWithoutDocs === true;
        if (!skip && problems(s).length) throw fail(400, "The application is incomplete.");
        const unchecked = skip ? [] : Object.entries(s.docs).filter(([, d]) => d.status !== "Approved").map(([k]) => k);
        if (unchecked.length) throw fail(400, "Approve these documents first: " + unchecked.join(", "));
        const e = req.body?.eligibility || {}, note = clean(e.note, 500), registered = s.data.hasGstin === "Yes";
        if (e.confirmed !== true || note.length < 5) throw fail(400, "Confirm legal eligibility and write how you verified it.");
        if (!skip && !registered && !s.data.gstEnrolment) throw fail(400, "No GSTIN and no GST Enrolment ID/UIN: eligibility is not established. Keep it pending or request the details.");
        // Non-GST sellers are limited to their own state.
        const scope = (registered || skip) && e.scope === "All India" ? "All India" : "Own state only";
        u.status = "Approved";
        u.eligibility = { type: skip ? "Added by Admin without documents" : registered ? "GST Registered" : "Eligible Non-GST", scope, state: s.data.state || "", note, verifiedAt: now() };
        if (!s.sellerId) {
          const counter = db.collection("sellerCounters").doc("main"), c = await tx.get(counter);
          const n = Math.max(1, Number(c.exists ? c.data().last : 0) || 0) + 1;
          tx.set(counter, { last: n });
          u.sellerId = "SUDIP-SELLER-" + String(n).padStart(6, "0");
        }
      }
      u.message = ["request", "reject", "suspend"].includes(action) ? reason : "";
      u.history = addHistory(s, u.status + (u.message ? ": " + u.message : ""));
      tx.update(ref(id), u);
      return u.status;
    });
    await audit(req, id, "Action: " + action, reason);
    if (action !== "note") await syncSellerProducts(id, status === "Approved");
    res.json({ ok: true, status });
  }));

  // ---------- Seller products (phase 2) ----------
  // sellerProducts and sellerProductImages are server-only. Approved products are copied to the shop's products collection.
  const DEFAULT_CATEGORIES = [["electronics", "Electronics"], ["fashion", "Fashion"], ["home", "Home & Kitchen"], ["beauty", "Beauty & Personal Care"], ["accessories", "Accessories"]];
  const PRODUCT_MAX = 200;
  const productRef = id => db.collection("sellerProducts").doc(id);
  const imagesRef = id => db.collection("sellerProductImages").doc(id);
  const shopRef = id => db.collection("products").doc(id);
  const isImage = (v, max) => typeof v === "string" && v.length <= max && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+\/=]+$/.test(v);
  async function categories() {
    const snap = await db.collection("categories").get();
    const list = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (a.order || 0) - (b.order || 0)).map(c => [c.id, String(c.name || c.id)]);
    return list.length ? list : DEFAULT_CATEGORIES;
  }
  async function approvedSeller(uid) {
    const snap = await ref(uid).get();
    if (!snap.exists || snap.data().status !== "Approved") throw fail(403, "Only an approved seller can manage products.");
    return snap.data();
  }
  // What a seller or Admin sees: the saved details plus the live stock in the shop.
  async function productView(id, p) {
    const shop = await shopRef(id).get();
    const live = shop.exists && shop.data().active !== false;
    return { id, status: p.status === "Approved" && !shop.exists ? "Removed" : p.status, reason: p.reason || "", rev: p.rev, data: p.data, thumb: p.thumb, imageCount: p.imageCount,
      live, stock: p.status === "Approved" && live ? Number(shop.data().stock) || 0 : p.data.stock, updatedAt: p.updatedAt };
  }
  function hideInShop(tx, id, shop) {
    if (shop.exists && shop.data().active !== false) {
      tx.update(shopRef(id), { active: false, stock: 0 });
      return { hiddenStock: Number(shop.data().stock) || 0, hiddenBySystem: true };
    }
    return {};
  }
  // Suspended or re-checked sellers lose their listings; they come back when the seller is Approved again.
  async function syncSellerProducts(uid, approved) {
    const list = await db.collection("sellerProducts").where("sellerUid", "==", uid).get();
    for (const doc of list.docs) {
      await db.runTransaction(async tx => {
        const p = (await tx.get(productRef(doc.id))).data(), shop = await tx.get(shopRef(doc.id));
        if (!approved) { const u = hideInShop(tx, doc.id, shop); if (u.hiddenBySystem) tx.update(productRef(doc.id), u); }
        else if (p.status === "Approved" && p.hiddenBySystem && shop.exists) {
          tx.update(shopRef(doc.id), { active: true, stock: p.hiddenStock || 0 });
          tx.update(productRef(doc.id), { hiddenBySystem: false });
        }
      });
    }
  }

  app.get("/api/seller/products", ...seller, route(async (req, res) => {
    const s = await approvedSeller(req.user.uid);
    const list = await db.collection("sellerProducts").where("sellerUid", "==", req.user.uid).get();
    const products = await Promise.all(list.docs.map(d => productView(d.id, d.data())));
    res.json({ products: products.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)), categories: await categories(),
      defaults: { sellerName: s.data?.storeName || s.data?.fullName || "", phone: s.data?.contactPhone || s.data?.mobile || "" } });
  }));

  app.get("/api/seller/products/:id/images", ...seller, route(async (req, res) => {
    const id = validId(req.params.id), p = await productRef(id).get();
    if (!p.exists || p.data().sellerUid !== req.user.uid) throw fail(404, "Product not found.");
    res.json({ images: (await imagesRef(id).get()).data()?.images || [] });
  }));

  app.post("/api/seller/products", ...seller, route(async (req, res) => {
    const s = await approvedSeller(req.user.uid), b = req.body || {};
    const data = { name: clean(b.name, 120), sku: clean(b.sku, 40).toUpperCase(), cat: clean(b.cat, 60), desc: clean(b.desc, 1500),
      sellerName: clean(b.sellerName, 80), phone: clean(b.phone, 10), price: Number(b.price), mrp: Number(b.mrp || b.price), stock: Number(b.stock), deliveryCharge: Number(b.deliveryCharge || 0),
      opts: clean(b.opts, 300).split(",").map(x => x.trim().slice(0, 30)).filter(Boolean).slice(0, 20) };
    if (data.name.length < 3) throw fail(400, "Write the product name.");
    if (!/^[A-Z0-9_-]{2,40}$/.test(data.sku)) throw fail(400, "SKU: 2 to 40 letters, numbers, - or _.");
    if (!(await categories()).some(c => c[0] === data.cat)) throw fail(400, "Choose a category.");
    if (data.desc.length < 10) throw fail(400, "Write a description (at least 10 characters).");
    if (data.sellerName.length < 2) throw fail(400, "Write the seller or store name.");
    if (!/^[6-9][0-9]{9}$/.test(data.phone)) throw fail(400, "Write a valid 10-digit mobile number.");
    if (!(data.price >= 1 && data.price <= 1000000)) throw fail(400, "Enter a valid selling price.");
    if (!(data.mrp >= data.price && data.mrp <= 1000000)) throw fail(400, "MRP cannot be lower than the selling price.");
    if (!Number.isInteger(data.stock) || data.stock < 0 || data.stock > 100000) throw fail(400, "Enter a valid stock quantity.");
    if (!(data.deliveryCharge >= 0 && data.deliveryCharge <= 10000)) throw fail(400, "Enter a valid delivery charge.");
    const images = b.images === undefined ? null : b.images;
    if (images !== null) {
      if (!Array.isArray(images) || images.length < 1 || images.length > 4 || !images.every(x => isImage(x, 200000))) throw fail(400, "Add 1 to 4 product photos.");
      if (!isImage(b.thumb, 60000)) throw fail(400, "Product thumbnail is missing.");
    }
    const editing = b.id ? validId(b.id) : "";
    if (!editing && images === null) throw fail(400, "Add 1 to 4 product photos.");
    const id = editing || "S" + Date.now().toString(36) + crypto.randomBytes(5).toString("hex");
    const mine = (await db.collection("sellerProducts").where("sellerUid", "==", req.user.uid).get()).docs;
    if (!editing && mine.length >= PRODUCT_MAX) throw fail(400, "Product limit reached.");
    if (mine.some(d => d.id !== id && d.data().data.sku === data.sku)) throw fail(409, "You already use this SKU.");
    await db.runTransaction(async tx => {
      const old = await tx.get(productRef(id)), shop = await tx.get(shopRef(id));
      if (editing && (!old.exists || old.data().sellerUid !== req.user.uid)) throw fail(404, "Product not found.");
      const p = old.exists ? old.data() : {};
      // Every change goes back to the Admin, so the old listing is hidden until it is approved.
      hideInShop(tx, id, shop);
      tx.set(productRef(id), { sellerUid: req.user.uid, sellerId: s.sellerId, status: "Pending", reason: "", rev: (p.rev || 0) + 1, data,
        thumb: images ? b.thumb : p.thumb, imageCount: images ? images.length : p.imageCount, hiddenBySystem: false, createdAt: p.createdAt || now(), updatedAt: now() });
      if (images) tx.set(imagesRef(id), { sellerUid: req.user.uid, images });
    });
    res.json({ ok: true, id });
  }));

  app.post("/api/seller/products/:id/stock", ...seller, route(async (req, res) => {
    await approvedSeller(req.user.uid);
    const id = validId(req.params.id), stock = Number(req.body?.stock);
    if (req.body?.stock === "" || !Number.isInteger(stock) || stock < 0 || stock > 100000) throw fail(400, "Enter a valid stock quantity.");
    await db.runTransaction(async tx => {
      const p = await tx.get(productRef(id)), shop = await tx.get(shopRef(id));
      if (!p.exists || p.data().sellerUid !== req.user.uid) throw fail(404, "Product not found.");
      const live = p.data().status === "Approved";
      if (live && (!shop.exists || shop.data().active === false)) throw fail(409, "This product was removed or hidden by Admin.");
      if (live) tx.update(shopRef(id), { stock });
      tx.update(productRef(id), { data: { ...p.data().data, stock }, updatedAt: now() });
    });
    res.json({ ok: true });
  }));

  app.get("/api/seller/product-review", ...boss, route(async (_req, res) => {
    const [list, sellers] = await Promise.all([db.collection("sellerProducts").get(), db.collection("sellers").get()]);
    const who = new Map(sellers.docs.map(d => [d.id, d.data()]));
    const products = await Promise.all(list.docs.map(async d => {
      const p = d.data(), s = who.get(p.sellerUid) || {};
      return { ...(await productView(d.id, p)), seller: { sellerId: p.sellerId, email: s.email || "", status: s.status || "", scope: s.eligibility?.scope || "", state: s.eligibility?.state || "" } };
    }));
    res.json({ products: products.sort((a, b) => (a.status === "Pending" ? 0 : 1) - (b.status === "Pending" ? 0 : 1) || b.updatedAt.localeCompare(a.updatedAt)), categories: await categories() });
  }));

  app.get("/api/seller/product-review/:id/images", ...boss, route(async (req, res) => {
    res.json({ images: (await imagesRef(validId(req.params.id)).get()).data()?.images || [] });
  }));

  app.post("/api/seller/product-review/:id", ...boss, route(async (req, res) => {
    const id = validId(req.params.id), decision = clean(req.body?.decision, 10), reason = clean(req.body?.reason, 300);
    if (!["approve", "reject", "hide"].includes(decision)) throw fail(400, "Invalid action.");
    if (decision !== "approve" && reason.length < 3) throw fail(400, "Write a reason.");
    const owner = await db.runTransaction(async tx => {
      const snap = await tx.get(productRef(id));
      if (!snap.exists) throw fail(404, "Product not found.");
      const p = snap.data(), shop = await tx.get(shopRef(id)), sel = await tx.get(ref(p.sellerUid)), pics = await tx.get(imagesRef(id));
      if (req.body?.rev !== p.rev) throw fail(409, "The seller changed this product. Open it again.");
      if (decision === "hide" && p.status !== "Approved") throw fail(409, "Only an approved product can be hidden.");
      if (decision !== "hide" && p.status !== "Pending") throw fail(409, "This product is not waiting for approval.");
      if (decision !== "approve") {
        hideInShop(tx, id, shop);
        tx.update(productRef(id), { status: decision === "hide" ? "Hidden" : "Rejected", reason, hiddenBySystem: false, updatedAt: now() });
        return p.sellerUid;
      }
      if (!sel.exists || sel.data().status !== "Approved") throw fail(409, "The seller is not approved.");
      // Checkout cannot yet limit delivery by state, so the Admin must accept that responsibility.
      if (sel.data().eligibility?.scope !== "All India" && req.body?.stateOk !== true) throw fail(400, "This seller may sell only in their own state. Confirm that you will handle that restriction.");
      const d = p.data, images = pics.data()?.images || [];
      const old = shop.exists ? shop.data() : {};
      tx.set(shopRef(id), { id, name: d.name, cat: d.cat, price: d.price, mrp: d.mrp, stock: d.stock, pop: old.pop || 50, icon: "📦", hue: 220,
        desc: d.desc + "\n\nSold by: " + d.sellerName + " (" + p.sellerId + ")", opts: d.opts, active: true, sample: false, imgCount: images.length, thumb: p.thumb,
        sellerId: p.sellerId, createdAt: old.createdAt || now() });
      tx.set(db.collection("productImages").doc(id), { images });
      tx.update(productRef(id), { status: "Approved", reason: "", hiddenBySystem: false, updatedAt: now() });
      return p.sellerUid;
    });
    await audit(req, owner, "Product " + decision, id + " " + reason);
    res.json({ ok: true });
  }));
};