"use strict";

// SUDIP INDUSTRY — Manual Seller Payouts
// Commission is configurable in Firestore settings/payouts.
// Payout eligibility requires every shipment belonging to that seller
// to have a Shiprocket Delivered status.

module.exports = function registerPayouts(app, { db, crypto, requireUser, requireAdmin }) {
  const fail = (status, message) => Object.assign(new Error(message), { status });
  const clean = (v, max = 100) => typeof v === "string" ? v.trim().slice(0, max) : "";
  const money = n => Math.round((Number(n) + Number.EPSILON) * 100) / 100;
  const now = () => new Date().toISOString();
  const settingsRef = db.collection("settings").doc("payouts");

  const route = fn => async (req, res) => {
    try {
      await fn(req, res);
    } catch (e) {
      if (!e.status) console.error("Seller payout error:", e.message);
      res.status(e.status || 500).json({
        error: e.status ? e.message : "Payout request failed."
      });
    }
  };

  const payoutId = (orderId, sellerUid) =>
    crypto.createHash("sha256").update(orderId + ":" + sellerUid).digest("hex");

  function decryptAccount(value) {
    if (!value || !value.iv || !value.tag || !value.data) return "";

    const raw = String(process.env.MEMBER_ENCRYPTION_KEY || "").trim();
    if (!/^[a-fA-F0-9]{64}$/.test(raw)) {
      throw new Error("MEMBER_ENCRYPTION_KEY is not configured.");
    }

    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      Buffer.from(raw, "hex"),
      Buffer.from(value.iv, "base64")
    );

    decipher.setAuthTag(Buffer.from(value.tag, "base64"));

    return Buffer.concat([
      decipher.update(Buffer.from(value.data, "base64")),
      decipher.final()
    ]).toString("utf8");
  }

  async function commissionRate() {
    const snap = await settingsRef.get();
    const rate = Number(snap.exists ? snap.data().commissionRate : 5);

    if (!Number.isFinite(rate) || rate < 0 || rate > 50) {
      throw fail(500, "Payout commission setting is invalid.");
    }

    return rate;
  }

  async function resolveSellerUid(item) {
    if (item && /^[A-Za-z0-9_-]{1,128}$/.test(String(item.sellerUid || ""))) {
      return item.sellerUid;
    }

    const id = clean(item && item.id, 128);
    if (!id) return "";

    const sellerProduct = await db.collection("sellerProducts").doc(id).get();
    if (sellerProduct.exists) {
      const uid = clean(sellerProduct.data().sellerUid, 128);
      if (uid) return uid;
    }

    const product = await db.collection("products").doc(id).get();
    if (product.exists) {
      const p = product.data();
      const uid = clean(p.sellerUid, 128);
      if (uid) return uid;

      const sellerId = clean(p.sellerId, 60);
      if (sellerId) {
        const matches = await db.collection("sellers")
          .where("sellerId", "==", sellerId)
          .limit(2)
          .get();

        if (matches.size === 1) return matches.docs[0].id;
      }
    }

    return "";
  }

  function isDelivered(status) {
    const value = String(status || "").trim().toLowerCase();
    return value === "delivered" || value === "shipment delivered";
  }

  async function sellerShipmentsDelivered(order, sellerUid) {
    const shipments = Array.isArray(order.shipments) ? order.shipments : [];
    const own = shipments.filter(s => String(s.sellerUid || "") === sellerUid);

    if (!own.length) return false;

    return own.every(s =>
      isDelivered(s.trackingStatus) ||
      isDelivered(s.status) ||
      isDelivered(s.current_status)
    );
  }

  async function sellerBankDetails(uid) {
    const snap = await db.collection("sellers").doc(uid).get();

    if (!snap.exists) {
      return { sellerName: "Seller profile not found", bankReady: false };
    }

    const s = snap.data();
    const d = s.data || {};
    let accountNumber = "";

    try {
      accountNumber = s.account ? decryptAccount(s.account) : "";
    } catch (e) {
      console.error("Seller bank account decryption failed:", e.message);
    }

    const bankReady = !!(
      accountNumber &&
      d.accountHolder &&
      d.bankName &&
      d.ifsc &&
      /^[0-9]{9,18}$/.test(accountNumber) &&
      /^[A-Z]{4}0[A-Z0-9]{6}$/.test(String(d.ifsc).toUpperCase())
    );

    return {
      sellerName: clean(d.storeName || d.fullName || d.businessName || s.email, 100),
      sellerId: clean(s.sellerId, 60),
      email: clean(s.email, 160),
      accountHolder: clean(d.accountHolder, 100),
      bankName: clean(d.bankName, 100),
      accountNumber,
      accountLast4: clean(s.accountLast4, 4),
      ifsc: clean(d.ifsc, 11).toUpperCase(),
      branch: clean(d.branch, 100),
      bankReady
    };
  }

  async function calculateSellerAmount(order, sellerUid, rate) {
    if (!Array.isArray(order.items) || !order.items.length) {
      throw fail(400, "Order items are missing.");
    }

    let subtotal = 0;
    let found = false;

    for (const item of order.items) {
      const uid = await resolveSellerUid(item);
      if (uid !== sellerUid) continue;

      found = true;
      const price = Number(item.price);
      const qty = Number(item.qty);

      if (
        !Number.isFinite(price) ||
        price < 0 ||
        !Number.isInteger(qty) ||
        qty < 1
      ) {
        throw fail(400, "Invalid order item amount.");
      }

      subtotal += price * qty;
    }

    subtotal = money(subtotal);

    if (!found || subtotal <= 0) {
      throw fail(404, "No valid products found for this seller.");
    }

    const commission = money(subtotal * rate / 100);
    return {
      subtotal,
      commission,
      payout: money(subtotal - commission)
    };
  }

  // Build payout rows using shipment delivery status.
  // The parent order status is not required to be Delivered.
  async function buildRows() {
    const rate = await commissionRate();

    // Read orders without filtering on parent order status.
    // Shiprocket shipment status is checked separately below.
    const ordersSnap = await db.collection("orders")
      .limit(500)
      .get();

    const rows = [];

    for (const orderDoc of ordersSnap.docs) {
      const order = orderDoc.data();

      if (
        ["Cashfree", "Online QR"].includes(String(order.payment || "")) &&
        order.paymentStatus !== "Verified"
      ) continue;

      const groups = new Map();

      for (const item of order.items || []) {
        const uid = await resolveSellerUid(item);
        if (!uid) continue;

        if (!groups.has(uid)) groups.set(uid, []);
        groups.get(uid).push(item);
      }

      for (const [sellerUid] of groups) {
        if (!await sellerShipmentsDelivered(order, sellerUid)) continue;

        const amounts = await calculateSellerAmount(order, sellerUid, rate);
        const id = payoutId(orderDoc.id, sellerUid);

        const [payoutSnap, bank] = await Promise.all([
          db.collection("sellerPayouts").doc(id).get(),
          sellerBankDetails(sellerUid)
        ]);

        const saved = payoutSnap.exists ? payoutSnap.data() : {};

        rows.push({
          id,
          orderId: orderDoc.id,
          sellerUid,
          sellerName: bank.sellerName,
          sellerId: bank.sellerId,
          email: bank.email,
          bankReady: bank.bankReady,
          accountHolder: bank.accountHolder,
          bankName: bank.bankName,
          accountNumber: bank.accountNumber,
          accountLast4: bank.accountLast4,
          ifsc: bank.ifsc,
          branch: bank.branch,
          productSubtotal: amounts.subtotal,
          commissionRate: rate,
          commission: amounts.commission,
          payoutAmount: amounts.payout,
          status: saved.status === "Paid" ? "Paid" : "Pending",
          utr: clean(saved.utr, 50),
          paidAt: clean(saved.paidAt, 50),
          createdAt: order.createdAt && order.createdAt.toDate
            ? order.createdAt.toDate().toISOString()
            : clean(order.createdAt, 50)
        });
      }
    }

    return {
      rate,
      rows: rows.sort((a, b) =>
        String(b.createdAt).localeCompare(String(a.createdAt))
      )
    };
  }

  // Read commission setting and payout records.
  app.get("/api/admin/payouts", requireUser, requireAdmin, route(async (_req, res) => {
    const data = await buildRows();

    res.setHeader("Cache-Control", "no-store");
    res.json({
      commissionRate: data.rate,
      rows: data.rows,
      pendingTotal: money(data.rows
        .filter(x => x.status !== "Paid")
        .reduce((sum, x) => sum + x.payoutAmount, 0)),
      paidTotal: money(data.rows
        .filter(x => x.status === "Paid")
        .reduce((sum, x) => sum + x.payoutAmount, 0))
    });
  }));

  // Update commission percentage (Admin only).
  app.post("/api/admin/payouts/settings", requireUser, requireAdmin, route(async (req, res) => {
    const rate = Number(req.body && req.body.commissionRate);

    if (!Number.isFinite(rate) || rate < 0 || rate > 50) {
      throw fail(400, "Commission must be between 0 and 50 percent.");
    }

    await settingsRef.set({
      commissionRate: money(rate),
      updatedAt: now(),
      updatedBy: req.user.uid
    }, { merge: true });

    res.json({ ok: true, commissionRate: money(rate) });
  }));

  // Record a manual bank transfer after the Admin has actually sent it.
  app.post("/api/admin/payouts/mark-paid", requireUser, requireAdmin, route(async (req, res) => {
    const orderId = clean(req.body && req.body.orderId, 60);
    const sellerUid = clean(req.body && req.body.sellerUid, 128);
    const utr = clean(req.body && req.body.utr, 50);

    if (!/^[A-Za-z0-9_-]{1,60}$/.test(orderId)) {
      throw fail(400, "Invalid order ID.");
    }

    if (!/^[A-Za-z0-9_-]{1,128}$/.test(sellerUid)) {
      throw fail(400, "Invalid seller ID.");
    }

    if (!/^[A-Za-z0-9-]{4,50}$/.test(utr)) {
      throw fail(400, "Enter a valid bank UTR or payment reference.");
    }

    const orderRef = db.collection("orders").doc(orderId);
    const orderSnap = await orderRef.get();

    if (!orderSnap.exists) {
      throw fail(404, "Order not found.");
    }

    const order = orderSnap.data();

    // Parent order status is not required.
    // All shipments for this seller must be Delivered.
    if (!await sellerShipmentsDelivered(order, sellerUid)) {
      throw fail(409, "All Shiprocket shipments for this seller must be Delivered first.");
    }

    if (
      ["Cashfree", "Online QR"].includes(String(order.payment || "")) &&
      order.paymentStatus !== "Verified"
    ) {
      throw fail(409, "Order payment is not verified.");
    }

    const rate = await commissionRate();
    const amounts = await calculateSellerAmount(order, sellerUid, rate);
    const bank = await sellerBankDetails(sellerUid);

    if (!bank.bankReady) {
      throw fail(409, "Seller bank details are incomplete or invalid.");
    }

    const id = payoutId(orderId, sellerUid);
    const ref = db.collection("sellerPayouts").doc(id);
    const timestamp = now();

    await db.runTransaction(async tx => {
      const old = await tx.get(ref);

      if (old.exists && old.data().status === "Paid") {
        throw fail(409, "This seller payout has already been marked Paid.");
      }

      tx.set(ref, {
        orderId,
        sellerUid,
        productSubtotal: amounts.subtotal,
        commissionRate: rate,
        commission: amounts.commission,
        payoutAmount: amounts.payout,
        status: "Paid",
        utr,
        paidAt: timestamp,
        paidByUid: req.user.uid,
        paidByEmail: clean(req.user.email, 160),
        updatedAt: timestamp
      }, { merge: true });
    });

    res.json({
      ok: true,
      status: "Paid",
      orderId,
      sellerUid,
      utr,
      payoutAmount: amounts.payout
    });
  }));

  console.log("SUDIP INDUSTRY manual seller payouts loaded.");
};