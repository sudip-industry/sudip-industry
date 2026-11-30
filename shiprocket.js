
"use strict";

// SUDIP INDUSTRY — Shiprocket Multi-Seller Shipping
// One separate shipment per seller in an order.
// Requires Node.js 20+, Express and Firebase Admin.

module.exports = function registerShiprocket(app, { db, requireUser, requireAdmin }) {
  const BASE = "https://apiv2.shiprocket.in/v1/external";
  const DEFAULT_WEIGHT = Number(process.env.SHIPROCKET_DEFAULT_WEIGHT_KG || 1);
  const LENGTH = Number(process.env.SHIPROCKET_LENGTH_CM || 20);
  const BREADTH = Number(process.env.SHIPROCKET_BREADTH_CM || 15);
  const HEIGHT = Number(process.env.SHIPROCKET_HEIGHT_CM || 10);

  let tokenCache = "";
  let tokenExpiry = 0;

  const clean = (v, n = 200) =>
    typeof v === "string" ? v.trim().slice(0, n) : "";

  const fail = (status, message) =>
    Object.assign(new Error(message), { status });

  const route = fn => async (req, res) => {
    try {
      await fn(req, res);
    } catch (e) {
      console.error("Shiprocket:", e.message);
      res.status(e.status || 500).json({
        error: e.status ? e.message : "Shiprocket request failed."
      });
    }
  };

  async function api(path, options = {}) {
    const token = await getToken();
    const response = await fetch(BASE + path, {
      ...options,
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
        ...(options.headers || {})
      },
      signal: AbortSignal.timeout(25000)
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok) {
      console.error("Shiprocket API response:", response.status, JSON.stringify(body).slice(0, 1000));
      throw new Error(
        body.message || body.error || "Shiprocket API error: " + response.status
      );
    }
    return body;
  }

  async function getToken() {
    if (tokenCache && Date.now() < tokenExpiry) return tokenCache;

    const email = process.env.SHIPROCKET_EMAIL;
    const password = process.env.SHIPROCKET_PASSWORD;

    if (!email || !password) {
      throw new Error("SHIPROCKET_EMAIL or SHIPROCKET_PASSWORD missing in Render.");
    }

    const response = await fetch(BASE + "/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
      signal: AbortSignal.timeout(20000)
    });

    const body = await response.json().catch(() => ({}));

    if (!response.ok || !body.token) {
      throw new Error("Shiprocket login failed.");
    }

    tokenCache = body.token;
    // Refresh before the normal token expiry.
    tokenExpiry = Date.now() + 7 * 24 * 60 * 60 * 1000;
    return tokenCache;
  }

  async function getSeller(uid) {
    const snap = await db.collection("sellers").doc(uid).get();
    if (!snap.exists) throw fail(400, "Seller profile not found: " + uid);

    const seller = snap.data();
    if (seller.status !== "Approved") {
      throw fail(400, "Seller is not approved: " + uid);
    }

    const d = seller.data || {};
    const pickup = {
      name: clean(d.contactPerson || d.fullName || d.storeName, 80),
      phone: clean(d.contactPhone || d.mobile || d.businessPhone, 10),
      address: clean(d.pickupAddress, 200),
      city: clean(d.pickupCity, 60),
      state: clean(d.pickupState, 60),
      pin: clean(d.pickupPin, 6),
      email: clean(seller.email || d.businessEmail, 100)
    };

    if (
      !pickup.name ||
      !/^[6-9]\d{9}$/.test(pickup.phone) ||
      !pickup.address ||
      !pickup.city ||
      !pickup.state ||
      !/^[1-9]\d{5}$/.test(pickup.pin)
    ) {
      throw fail(400, "Complete seller pickup address and contact details first.");
    }

    return { seller, pickup };
  }

  async function resolveSellerUid(item) {
    if (item.sellerUid) return item.sellerUid;

    const id = clean(item.id, 128);
    if (!id) throw fail(400, "Order item has no product ID.");

    const sellerProduct = await db.collection("sellerProducts").doc(id).get();

    if (sellerProduct.exists) {
      const uid = sellerProduct.data().sellerUid;
      if (uid) return uid;
    }

    const product = await db.collection("products").doc(id).get();

    if (product.exists) {
      const uid = product.data().sellerUid || product.data().sellerId;
      if (uid && /^[A-Za-z0-9_-]{1,128}$/.test(uid)) return uid;
    }

    throw fail(400, "Seller UID not found for product: " + id);
  }

  async function customerPin(pin) {
    if (!/^[1-9]\d{5}$/.test(pin)) {
      throw fail(400, "Customer PIN code is invalid.");
    }

    const response = await fetch(
      "https://api.postalpincode.in/pincode/" + pin,
      { signal: AbortSignal.timeout(12000) }
    );

    const data = await response.json().catch(() => []);
    const location = data?.[0]?.PostOffice?.[0];

    if (!location) throw fail(400, "Customer PIN code could not be verified.");

    return {
      city: location.District || location.Block || "",
      state: location.State || ""
    };
  }

  async function createPickupLocation(uid, pickup) {
    // Shiprocket pickup location must be registered in the account
    // before a shipment can use its pickup_location name.
    const locationName = "SI_" + uid.replace(/[^A-Za-z0-9]/g, "").slice(0, 25);

    const existing = await api("/settings/company/pickup");
    const locations = Array.isArray(existing.data) ? existing.data : [];
    const found = locations.find(x =>
      String(x.pickup_location || "").toLowerCase() === locationName.toLowerCase()
    );

    if (found) return locationName;

    await api("/settings/company/addpickup", {
      method: "POST",
      body: JSON.stringify({
        pickup_location: locationName,
        name: pickup.name,
        email: pickup.email || "seller@sudip-industry.invalid",
        phone: pickup.phone,
        address: pickup.address,
        address_2: "",
        city: pickup.city,
        state: pickup.state,
        country: "India",
        pin_code: Number(pickup.pin)
      })
    });

    return locationName;
  }

  function splitItems(items) {
    const groups = new Map();

    for (const item of items) {
      const uid = item.sellerUid;
      if (!groups.has(uid)) groups.set(uid, []);
      groups.get(uid).push(item);
    }

    return groups;
  }

  async function createOneShipment(orderId, order, uid, items, index, customerLocation) {
    const { seller, pickup } = await getSeller(uid);
    const pickupLocation = await createPickupLocation(uid, pickup);

    const products = items.map(item => ({
      name: clean(item.name || item.id, 100),
      sku: clean(item.id, 50),
      units: Number(item.qty),
      selling_price: Number(item.price),
      discount: 0,
      tax: 0,
      hsn: ""
    }));

    const subtotal = products.reduce(
      (sum, item) => sum + item.units * item.selling_price,
      0
    );

    if (!Number.isFinite(subtotal) || subtotal <= 0) {
      throw fail(400, "Invalid seller shipment amount.");
    }

    const orderSuffix = "-" + String(index + 1).padStart(2, "0");
    const shipmentOrderId = (orderId + orderSuffix).slice(0, 50);

    const isCod = ["cod", "cash on delivery", "cash-on-delivery"]
      .includes(String(order.payment || "").toLowerCase());

    const payload = {
      order_id: shipmentOrderId,
      order_date: new Date().toISOString().slice(0, 10),
      pickup_location: pickupLocation,
      billing_customer_name: clean(order.name, 80),
      billing_last_name: "",
      billing_address: clean(order.address, 200),
      billing_address_2: "",
      billing_city: customerLocation.city,
      billing_pincode: Number(order.pin),
      billing_state: customerLocation.state,
      billing_country: "India",
      billing_email: clean(order.email || "customer@sudip-industry.invalid", 100),
      billing_phone: clean(order.phone, 10),
      shipping_is_billing: true,
      order_items: products,
      payment_method: isCod ? "COD" : "Prepaid",
      sub_total: Number(subtotal.toFixed(2)),
      length: LENGTH,
      breadth: BREADTH,
      height: HEIGHT,
      weight: DEFAULT_WEIGHT,
      vendor_details: {
        email: pickup.email,
        name: pickup.name,
        phone: pickup.phone,
        address: pickup.address,
        city: pickup.city,
        state: pickup.state,
        pin_code: pickup.pin
      }
    };

    const created = await api("/shipments/create/forward-shipment", {
      method: "POST",
      body: JSON.stringify(payload)
    });

    const shipmentId = created.shipment_id || created.payload?.shipment_id;
    const awb = created.awb_code || created.payload?.awb_code || "";

    if (!shipmentId) {
      throw new Error("Shiprocket did not return a shipment ID.");
    }

    return {
      sellerUid: uid,
      sellerId: seller.sellerId || "",
      orderId: shipmentOrderId,
      shipmentId,
      awb,
      courierName: created.courier_name || "",
      status: "Created",
      items: items.map(i => ({
        id: i.id,
        name: i.name,
        qty: i.qty
      })),
      pickupLocation,
      createdAt: new Date().toISOString()
    };
  }

  app.post("/api/shipments/create", requireUser, requireAdmin, route(async (req, res) => {
    const orderId = clean(req.body?.orderId, 60);

    if (!/^[A-Za-z0-9_-]{1,60}$/.test(orderId)) {
      throw fail(400, "Invalid order ID.");
    }

    const orderRef = db.collection("orders").doc(orderId);
    const orderSnap = await orderRef.get();

    if (!orderSnap.exists) throw fail(404, "Order not found.");

    const order = orderSnap.data();

    if (order.status !== "Confirmed") {
      throw fail(409, "Confirm the order before creating shipments.");
    }

    if (
      ["Cashfree", "Online QR"].includes(order.payment) &&
      order.paymentStatus !== "Verified"
    ) {
      throw fail(409, "Payment is not verified.");
    }

    if (Array.isArray(order.shipments) && order.shipments.length) {
      return res.json({
        ok: true,
        alreadyCreated: true,
        shipments: order.shipments
      });
    }

    if (!Array.isArray(order.items) || !order.items.length) {
      throw fail(400, "Order has no items.");
    }

    const grouped = new Map();

    for (const item of order.items) {
      const uid = await resolveSellerUid(item);
      if (!grouped.has(uid)) grouped.set(uid, []);
      grouped.get(uid).push(item);
    }

    const location = await customerPin(clean(order.pin, 6));
    const shipments = [];
    const errors = [];

    for (const [uid, items] of grouped.entries()) {
      try {
        const shipment = await createOneShipment(
          orderId,
          order,
          uid,
          items,
          shipments.length,
          location
        );
        shipments.push(shipment);
      } catch (e) {
        errors.push({
          sellerUid: uid,
          error: e.message
        });
      }
    }

    if (shipments.length) {
      await orderRef.update({
        shipments,
        shipmentStatus: errors.length ? "Partially Created" : "Created",
        shipmentUpdatedAt: new Date().toISOString(),
        shipmentErrors: errors
      });

      for (const shipment of shipments) {
        if (shipment.awb) {
          await db.collection("shipmentTracking").doc(String(shipment.awb)).set({
            orderId,
            sellerUid: shipment.sellerUid,
            shipmentId: shipment.shipmentId,
            createdAt: shipment.createdAt
          });
        }
      }
    }

    res.json({
      ok: errors.length === 0,
      shipments,
      errors,
      message: errors.length
        ? "Some seller shipments could not be created."
        : "Seller-wise shipments created."
    });
  }));

  // SHIPROCKET WEBHOOK
  app.post("/api/courier-events", route(async (req, res) => {
    const secret = process.env.SHIPROCKET_WEBHOOK_TOKEN;
    const supplied =
      req.get("x-api-key") ||
      req.get("x-shiprocket-token") ||
      "";

    if (!secret || supplied !== secret) {
      return res.status(401).json({ error: "Invalid webhook token." });
    }

    const body = req.body || {};
    const awb = clean(body.awb || body.awb_code, 80);

    if (!awb) return res.status(400).json({ error: "AWB missing." });

    const tracking = await db.collection("shipmentTracking").doc(awb).get();

    if (!tracking.exists) {
      return res.json({ received: true, matched: false });
    }

    const map = tracking.data();
    const orderRef = db.collection("orders").doc(map.orderId);

    const status = clean(
      body.current_status ||
      body.status ||
      body.shipment_status ||
      body.status_name,
      80
    );

    const update = {
      status: status || "Updated",
      trackingStatus: status || "Updated",
      lastEvent: body,
      updatedAt: new Date().toISOString()
    };

    await db.runTransaction(async tx => {
      const snap = await tx.get(orderRef);
      if (!snap.exists) return;

      const order = snap.data();
      const shipments = (order.shipments || []).map(s =>
        String(s.awb || "") === awb ? { ...s, ...update } : s
      );

      tx.update(orderRef, {
        shipments,
        shipmentUpdatedAt: update.updatedAt
      });
      tx.set(db.collection("shipmentTracking").doc(awb), update, { merge: true });
    });

    res.json({ received: true, matched: true });
  }));

  app.get("/api/shipments/:orderId", requireUser, route(async (req, res) => {
    const orderId = clean(req.params.orderId, 60);
    const snap = await db.collection("orders").doc(orderId).get();

    if (!snap.exists) throw fail(404, "Order not found.");

    const order = snap.data();
    const isAdmin = String(req.user.email || "").toLowerCase() ===
      String(process.env.ADMIN_EMAIL || "").toLowerCase();

    if (!isAdmin && order.ownerId !== req.user.uid) {
      throw fail(403, "You cannot view this shipment.");
    }

    res.setHeader("Cache-Control", "no-store");
    res.json({
      orderId,
      shipmentStatus: order.shipmentStatus || "",
      shipments: order.shipments || []
    });
  }));

  console.log("SUDIP INDUSTRY Shiprocket routes registered.");
};
