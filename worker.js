
const COOKIE_NAME = "pg_admin_session";
const SESSION_TTL = 60 * 60 * 8;
const ALLOWED_NETWORKS = ["Vodacom", "Yas", "Airtel", "Halotel"];
const ORDER_LIMIT = 500;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers
    }
  });
}

function safeEqual(a, b) {
  const aa = new TextEncoder().encode(a);
  const bb = new TextEncoder().encode(b);
  if (aa.length !== bb.length) return false;

  let diff = 0;
  for (let i = 0; i < aa.length; i++) {
    diff |= aa[i] ^ bb[i];
  }
  return diff === 0;
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) {
    s += String.fromCharCode(b);
  }
  return btoa(s)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return b64url(
    await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(value)
    )
  );
}

async function makeSession(secret) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const payload = b64url(
    new TextEncoder().encode(JSON.stringify({ exp }))
  );

  return `${payload}.${await sign(payload, secret)}`;
}

async function validSession(request, secret) {
  const cookieHeader = request.headers.get("Cookie") || "";

  const match = cookieHeader
    .split(";")
    .map(x => x.trim())
    .find(x => x.startsWith(COOKIE_NAME + "="));

  if (!match) return false;

  const token = decodeURIComponent(
    match.slice(COOKIE_NAME.length + 1)
  );

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  if (!safeEqual(parts[1], await sign(parts[0], secret))) {
    return false;
  }

  try {
    const payload = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(
          atob(parts[0].replace(/-/g, "+").replace(/_/g, "/")),
          c => c.charCodeAt(0)
        )
      )
    );

    return payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function cookie(value, maxAge) {
  return `${COOKIE_NAME}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function readBundles(env) {
  const raw = await env.BUNDLES.get("catalog");

  if (!raw) return [];

  try {
    const items = JSON.parse(raw);
    return Array.isArray(items) ? items : [];
  } catch {
    return [];
  }
}

async function readOrders(env) {
  const raw = await env.ORDERS.get("orders");

  if (!raw) return [];

  try {
    const orders = JSON.parse(raw);
    return Array.isArray(orders) ? orders : [];
  } catch {
    return [];
  }
}

async function requireAdmin(request, env) {
  return await validSession(
    request,
    env.SESSION_SECRET || ""
  );
}

async function api(request, env) {
  const url = new URL(request.url);

  // CONFIGURATION CHECK
  if (
    url.pathname === "/api/config-check" &&
    request.method === "GET"
  ) {
    return json({
      adminPassword: Boolean(env.ADMIN_PASSWORD),
      sessionSecret: Boolean(env.SESSION_SECRET),
      bundles: Boolean(env.BUNDLES),
      orders: Boolean(env.ORDERS)
    });
  }

  // PUBLIC BUNDLE LIST
  if (
    url.pathname === "/api/bundles" &&
    request.method === "GET"
  ) {
    return json(
      await readBundles(env),
      200,
      { "cache-control": "public, max-age=30" }
    );
  }

  // ADMIN LOGIN
  if (
    url.pathname === "/api/login" &&
    request.method === "POST"
  ) {
    if (
      !env.ADMIN_PASSWORD ||
      !env.SESSION_SECRET ||
      !env.BUNDLES
    ) {
      return json(
        { error: "Admin secrets or KV binding are not configured." },
        503
      );
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    if (
      !safeEqual(
        String(body.password || ""),
        env.ADMIN_PASSWORD
      )
    ) {
      return json(
        { error: "Password si sahihi." },
        401
      );
    }

    const token = await makeSession(env.SESSION_SECRET);

    return json(
      { ok: true },
      200,
      { "set-cookie": cookie(token, SESSION_TTL) }
    );
  }

  // ADMIN LOGOUT
  if (
    url.pathname === "/api/logout" &&
    request.method === "POST"
  ) {
    return json(
      { ok: true },
      200,
      { "set-cookie": cookie("", 0) }
    );
  }

  // CHECK ADMIN SESSION
  if (
    url.pathname === "/api/admin/session" &&
    request.method === "GET"
  ) {
    return json({
      authenticated: await requireAdmin(request, env)
    });
  }

  // SAVE CUSTOMER ORDER
  if (
    url.pathname === "/api/orders" &&
    request.method === "POST"
  ) {
    if (!env.ORDERS || !env.BUNDLES) {
      return json(
        { error: "Order storage is not configured." },
        503
      );
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa za oda si sahihi." }, 400);
    }

    const network = String(body.network || "").trim();
    const bundle = String(body.bundle || "").trim();
    const phone = String(body.phone || "").replace(/[\s()-]/g, "");
    const customerName = String(body.customerName || "").trim().slice(0, 60);

    if (
      !ALLOWED_NETWORKS.includes(network) ||
      !bundle ||
      bundle.length > 40 ||
      !/^\+?[0-9]{7,15}$/.test(phone)
    ) {
      return json(
        { error: "Kagua mtandao, kifurushi na namba ya simu." },
        400
      );
    }

    // Confirm bundle and price from the official catalog
    const catalog = await readBundles(env);

    const selected = catalog.find(item =>
      item.network === network &&
      item.bundle === bundle
    );

    if (!selected) {
      return json(
        { error: "Kifurushi hakipatikani tena. Refresh ukurasa ujaribu tena." },
        409
      );
    }

    const orders = await readOrders(env);

    const order = {
      id: crypto.randomUUID(),
      customerName,
      phone,
      network,
      bundle,
      price: Number(selected.price),
      status: "Pending",
      createdAt: new Date().toISOString()
    };

    orders.unshift(order);

    await env.ORDERS.put(
      "orders",
      JSON.stringify(orders.slice(0, ORDER_LIMIT))
    );

    const message = [
      "HABARI POPULAR GAINS, NAOMBA KUAGIZA:",
      "Oda: " + order.id,
      "Jina: " + (customerName || "—"),
      "Namba ya kupokea: " + phone,
      "Mtandao: " + network,
      "Kifurushi: " + bundle,
      "Bei: TSh " + order.price.toLocaleString("en-US")
    ].join("\n");

    return json({
      ok: true,
      order: {
        id: order.id,
        status: order.status,
        price: order.price
      },
      whatsappUrl:
        "https://wa.me/255675732757?text=" +
        encodeURIComponent(message)
    });
  }

  // ADMIN: VIEW ALL ORDERS
  if (
    url.pathname === "/api/admin/orders" &&
    request.method === "GET"
  ) {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    if (!env.ORDERS) {
      return json(
        { error: "Orders KV binding is missing." },
        503
      );
    }

    return json(await readOrders(env));
  }

  // ADMIN: CHANGE ORDER STATUS
  if (
    url.pathname === "/api/admin/orders" &&
    request.method === "PATCH"
  ) {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    if (!env.ORDERS) {
      return json(
        { error: "Orders KV binding is missing." },
        503
      );
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const id = String(body.id || "");
    const status = String(body.status || "");

    if (
      !id ||
      !["Pending", "Processing", "Completed", "Cancelled"].includes(status)
    ) {
      return json(
        { error: "Oda au status si sahihi." },
        400
      );
    }

    const orders = await readOrders(env);
    const index = orders.findIndex(item => item.id === id);

    if (index < 0) {
      return json({ error: "Oda haijapatikana." }, 404);
    }

    orders[index].status = status;
    orders[index].updatedAt = new Date().toISOString();

    await env.ORDERS.put(
      "orders",
      JSON.stringify(orders)
    );

    return json({
      ok: true,
      order: orders[index]
    });
  }

  // SAVE BUNDLE CATALOG
  if (
    url.pathname === "/api/admin/bundles" &&
    request.method === "PUT"
  ) {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    let items;

    try {
      items = await request.json();
    } catch {
      return json(
        { error: "Data si sahihi." },
        400
      );
    }

    if (!Array.isArray(items) || items.length > 300) {
      return json(
        { error: "Orodha ya vifurushi si sahihi." },
        400
      );
    }

    const clean = [];

    for (const item of items) {
      const network = String(item.network || "").trim();
      const bundle = String(item.bundle || "").trim();
      const price = Number(item.price);

      if (
        !ALLOWED_NETWORKS.includes(network) ||
        !bundle ||
        bundle.length > 40 ||
        !Number.isFinite(price) ||
        price < 0 ||
        price > 100000000
      ) {
        return json(
          { error: "Kagua mtandao, kifurushi na bei." },
          400
        );
      }

      clean.push({
        id: String(item.id || crypto.randomUUID()),
        network,
        bundle,
        price: Math.round(price)
      });
    }

    await env.BUNDLES.put(
      "catalog",
      JSON.stringify(clean)
    );

    return json({
      ok: true,
      bundles: clean
    });
  }

  return json(
    { error: "Not found." },
    404
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      return api(request, env);
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response(
      "Popular Gains Africa — assets binding is not configured.",
      { status: 500 }
    );
  }
};
