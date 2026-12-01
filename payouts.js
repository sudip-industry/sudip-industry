
"use strict";

// SUDIP INDUSTRY — Manual Seller Payout
// 5% commission on delivered product subtotal.
// Seller payout = product subtotal - 5% commission.
// Delivery charges are excluded.

module.exports = function registerPayouts(app, { db, crypto, requireUser, requireAdmin }) {
  const COMMISSION_RATE = 5;

  const fail = (status, message) =>
    Object.assign(new Error(message), { status });

  const route = fn => async (req, res) => {
    try {
      await fn(req, res);
    } catch (e) {
      console.error("Seller payout error:", e.message);
      res.status(e.status || 500).json({
        error: e.status ? e.message : "Payout request failed."
      });
    }
  };

  const clean = (v, max = 100) =>
    typeof v === "string" ? v.trim().slice(0, max) : "";

  const money = n => Math.round((Number(n) + Number.EPSILON) * 100) / 100;

  const payoutId = (orderId, sellerUid) =>
    crypto.createHash("sha256")
      .update(orderId + ":" + sellerUid)
      .digest("hex");

  function decryptAccount(value) {
    if (!value || !value.iv || !value.tag || !value.data) return "";

    const raw = String(process.env.MEMBER_ENCRYPTION_KEY || "").trim();
    if (!/^[a-fA-F0-9]{64}$/.test(raw)) {
      throw new Error("MEMBER_ENCRYPTION_KEY is not configured.");
    }

    const key = Buffer.from(raw, "hex");
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(value.iv, "base64")
    );

    decipher.setAuthTag(Buffer.from(value.tag, "base64"));

    return Buffer.concat([
      decipher.update(Buffer.from(value.data, "base64")),
      decipher.final()
    ]).toString("utf8");
  }

  async function sellerForItem(item) {
    if (item.sellerUid) return item.sellerUid;

    const id = clean(item.id, 128);
    if (!id) return "";

    const snap = await db.collection("sellerProducts").doc(id).get();

    if (snap.exists) {
      return clean(snap.data().sellerUid, 128);
    }

    return "";
  }

  async function calculateSellerAmount(order, sellerUid) {
    if (order.status !== "Delivered") {
      throw fail(409, "Only delivered orders qualify for seller payout.");
    }

    if (!Array.isArray(order.items) || !order.items.length) {
      throw fail(400, "Order items are missing.");
    }

    let subtotal = 0;

    for (const item of order.items) {
      const uid = await sellerForItem(item);

      if (uid !== sellerUid) continue;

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

    if (subtotal <= 0) {
      throw fail(404, "No eligible products found for this seller.");
    }

    const commission = money(subtotal * COMMISSION_RATE / 100);
    const payout = money(subtotal - commission);

    return { subtotal, commission, payout };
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
      accountNumber = decryptAccount(s.account);
    } catch (e) {
      console.error("Seller bank account decryption failed:", e.message);
    }

    return {
      sellerName: clean(d.storeName || d.fullName || d.businessName || s.email, 100),
      sellerId: clean(s.sellerId, 50),
      email: clean(s.email, 160),
      accountHolder: clean(d.accountHolder, 100),
      bankName: clean(d.bankName, 100),
      accountNumber,
      accountLast4: clean(s.accountLast4, 4),
      ifsc: clean(d.ifsc, 11),
      branch: clean(d.branch, 100),
      bankReady: !!(
        accountNumber &&
        d.accountHolder &&
        d.bankName &&
        d.ifsc
      )
    };
  }

  async function buildRows() {
    const ordersSnap = await db.collection("orders")
      .where("status", "==", "Delivered")
      .limit(500)
      .get();

    const rows = [];

    for (const orderDoc of ordersSnap.docs) {
      const order = orderDoc.data();
      const groups = new Map();

      for (const item of order.items || []) {
        const uid = await sellerForItem(item);
        if (!uid) continue;

        if (!groups.has(uid)) groups.set(uid, []);
        groups.get(uid).push(item);
      }

      for (const [sellerUid] of groups) {
        const amounts = await calculateSellerAmount(order, sellerUid);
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
          commissionRate: COMMISSION_RATE,
          commission: amounts.commission,
          payoutAmount: amounts.payout,
          status: saved.status || "Pending",
          utr: saved.utr || "",
          paidAt: saved.paidAt || "",
          createdAt: order.createdAt || ""
        });
      }
    }

    return rows.sort((a, b) =>
      String(b.createdAt).localeCompare(String(a.createdAt))
    );
  }

  // Admin: list delivered-order seller payouts.
  app.get("/api/admin/payouts", requireUser, requireAdmin, route(async (_req, res) => {
    const rows = await buildRows();

    res.setHeader("Cache-Control", "no-store");

    res.json({
      commissionRate: COMMISSION_RATE,
      rows,
      pendingTotal: money(rows
        .filter(x => x.status !== "Paid")
        .reduce((sum, x) => sum + x.payoutAmount, 0)),
      paidTotal: money(rows
        .filter(x => x.status === "Paid")
        .reduce((sum, x) => sum + x.payoutAmount, 0))
    });
  }));

  // Admin: mark a manually transferred bank payment as Paid.
  app.post("/api/admin/payouts/mark-paid", requireUser, requireAdmin, route(async (req, res) => {
    const orderId = clean(req.body?.orderId, 60);
    const sellerUid = clean(req.body?.sellerUid, 128);
    const utr = clean(req.body?.utr, 50);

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

    if (!orderSnap.exists) throw fail(404, "Order not found.");

    const order = orderSnap.data();
    const amounts = await calculateSellerAmount(order, sellerUid);
    const bank = await sellerBankDetails(sellerUid);

    if (!bank.bankReady) {
      throw fail(409, "Seller bank details are incomplete. Ask the seller to update them.");
    }

    const id = payoutId(orderId, sellerUid);
    const ref = db.collection("sellerPayouts").doc(id);
    const now = new Date().toISOString();

    await db.runTransaction(async tx => {
      const old = await tx.get(ref);

      if (old.exists && old.data().status === "Paid") {
        throw fail(409, "This seller payout has already been marked Paid.");
      }

      tx.set(ref, {
        orderId,
        sellerUid,
        productSubtotal: amounts.subtotal,
        commissionRate: COMMISSION_RATE,
        commission: amounts.commission,
        payoutAmount: amounts.payout,
        status: "Paid",
        utr,
        paidAt: now,
        paidByUid: req.user.uid,
        paidByEmail: clean(req.user.email, 160),
        updatedAt: now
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
