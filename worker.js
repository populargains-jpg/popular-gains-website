
const COOKIE_NAME = "pg_admin_session";
const AGENT_COOKIE_NAME = "pg_agent_session";

const SESSION_TTL = 60 * 60 * 8;
const AGENT_SESSION_TTL = 60 * 60 * 8;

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

async function makeSession(secret, ttl) {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const payload = b64url(
    new TextEncoder().encode(JSON.stringify({ exp }))
  );
  return `${payload}.${await sign(payload, secret)}`;
}

async function validSession(request, secret, cookieName) {
  const cookieHeader = request.headers.get("Cookie") || "";

  const match = cookieHeader
    .split(";")
    .map(x => x.trim())
    .find(x => x.startsWith(cookieName + "="));

  if (!match || !secret) return false;

  let token;
  try {
    token = decodeURIComponent(
      match.slice(cookieName.length + 1)
    );
  } catch {
    return false;
  }

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  if (!safeEqual(parts[1], await sign(parts[0], secret))) {
    return false;
  }

  try {
    const normalized = parts[0]
      .replace(/-/g, "+")
      .replace(/_/g, "/");

    const padded = normalized + "=".repeat(
      (4 - normalized.length % 4) % 4
    );

    const payload = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(
          atob(padded),
          c => c.charCodeAt(0)
        )
      )
    );

    return payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function requireAdmin(request, env) {
  return validSession(
    request,
    env.SESSION_SECRET || "",
    COOKIE_NAME
  );
}

async function requireAgent(request, env) {
  return validSession(
    request,
    env.SESSION_SECRET || "",
    AGENT_COOKIE_NAME
  );
}

// CUSTOMER CATALOG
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

// SEPARATE AGENT CATALOG
async function readAgentBundles(env) {
  const raw = await env.BUNDLES.get("agent_catalog");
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

function validateCatalog(items) {
  if (!Array.isArray(items) || items.length > 300) {
    return {
      ok: false,
      error: "Orodha ya vifurushi si sahihi."
    };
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
      return {
        ok: false,
        error: "Kagua mtandao, kifurushi na bei."
      };
    }

    clean.push({
      id: String(item.id || crypto.randomUUID()),
      network,
      bundle,
      price: Math.round(price)
    });
  }

  return { ok: true, clean };
}

async function saveOrder(env, order) {
  const orders = await readOrders(env);
  orders.unshift(order);

  await env.ORDERS.put(
    "orders",
    JSON.stringify(orders.slice(0, ORDER_LIMIT))
  );
}

async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // CONFIGURATION CHECK
  if (path === "/api/config-check" && method === "GET") {
    return json({
      adminPassword: Boolean(env.ADMIN_PASSWORD),
      agentPassword: Boolean(env.AGENT_PASSWORD),
      sessionSecret: Boolean(env.SESSION_SECRET),
      bundles: Boolean(env.BUNDLES),
      orders: Boolean(env.ORDERS)
    });
  }

  // CUSTOMER PUBLIC BUNDLE LIST
  if (path === "/api/bundles" && method === "GET") {
    return json(
      await readBundles(env),
      200,
      { "cache-control": "public, max-age=30" }
    );
  }

  // ADMIN LOGIN
  if (path === "/api/login" && method === "POST") {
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

    const token = await makeSession(
      env.SESSION_SECRET,
      SESSION_TTL
    );

    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(
          COOKIE_NAME,
          token,
          SESSION_TTL
        )
      }
    );
  }

  // ADMIN LOGOUT
  if (path === "/api/logout" && method === "POST") {
    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(COOKIE_NAME, "", 0)
      }
    );
  }

  // CHECK ADMIN SESSION
  if (path === "/api/admin/session" && method === "GET") {
    return json({
      authenticated: await requireAdmin(request, env)
    });
  }

  // AGENT LOGIN
  if (path === "/api/agent/login" && method === "POST") {
    if (!env.AGENT_PASSWORD || !env.SESSION_SECRET) {
      return json(
        { error: "Agent password or session secret is not configured." },
        503
      );
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa si sahihi." }, 400);
    }

    if (
      !safeEqual(
        String(body.password || ""),
        env.AGENT_PASSWORD
      )
    ) {
      return json(
        { error: "Agent password si sahihi." },
        401
      );
    }

    const token = await makeSession(
      env.SESSION_SECRET,
      AGENT_SESSION_TTL
    );

    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(
          AGENT_COOKIE_NAME,
          token,
          AGENT_SESSION_TTL
        )
      }
    );
  }

  // AGENT LOGOUT
  if (path === "/api/agent/logout" && method === "POST") {
    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(
          AGENT_COOKIE_NAME,
          "",
          0
        )
      }
    );
  }

  // CHECK AGENT SESSION
  if (path === "/api/agent/session" && method === "GET") {
    return json({
      authenticated: await requireAgent(request, env)
    });
  }

  // AGENT BUNDLE LIST - LOGIN REQUIRED
  if (path === "/api/agent-bundles" && method === "GET") {
    if (!await requireAgent(request, env)) {
      return json(
        { error: "Ingia kwanza kwa Agent Password." },
        401
      );
    }

    if (!env.BUNDLES) {
      return json(
        { error: "Agent price storage is missing." },
        503
      );
    }

    return json(await readAgentBundles(env));
  }

  // SAVE CUSTOMER ORDER
  if (path === "/api/orders" && method === "POST") {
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
    const customerName = String(body.customerName || "")
      .trim()
      .slice(0, 60);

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

    await saveOrder(env, order);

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

  // SAVE AGENT ORDER - LOGIN REQUIRED
  if (path === "/api/agent-orders" && method === "POST") {
    if (!await requireAgent(request, env)) {
      return json(
        { error: "Ingia kwanza kwa Agent Password." },
        401
      );
    }

    if (!env.ORDERS || !env.BUNDLES) {
      return json(
        { error: "Agent order storage is not configured." },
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
    const customerName = String(body.customerName || "")
      .trim()
      .slice(0, 60);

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

    const catalog = await readAgentBundles(env);
    const selected = catalog.find(item =>
      item.network === network &&
      item.bundle === bundle
    );

    if (!selected) {
      return json(
        { error: "Kifurushi cha agent hakipatikani tena." },
        409
      );
    }

    const order = {
      id: crypto.randomUUID(),
      orderType: "AGENT",
      customerName,
      phone,
      network,
      bundle,
      price: Number(selected.price),
      status: "Pending",
      createdAt: new Date().toISOString()
    };

    await saveOrder(env, order);

    const message = [
      "POPULAR GAINS - AGENT ORDER",
      "Oda: " + order.id,
      "Jina la agent: " + (customerName || "—"),
      "Namba ya kupokea: " + phone,
      "Mtandao: " + network,
      "Kifurushi: " + bundle,
      "Bei ya agent: TSh " + order.price.toLocaleString("en-US")
    ].join("\n");

    return json({
      ok: true,
      order: {
        id: order.id,
        orderType: "AGENT",
        status: order.status,
        price: order.price
      },
      whatsappUrl:
        "https://wa.me/255675732757?text=" +
        encodeURIComponent(message)
    });
  }

  // ADMIN: VIEW ALL ORDERS
  if (path === "/api/admin/orders" && method === "GET") {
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
  if (path === "/api/admin/orders" && method === "PATCH") {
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

  // ADMIN: VIEW AGENT BUNDLE CATALOG
  if (path === "/api/admin/agent-bundles" && method === "GET") {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    if (!env.BUNDLES) {
      return json(
        { error: "Agent price storage is missing." },
        503
      );
    }

    return json(await readAgentBundles(env));
  }

  // ADMIN: SAVE CUSTOMER BUNDLE CATALOG
  if (path === "/api/admin/bundles" && method === "PUT") {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    if (!env.BUNDLES) {
      return json({ error: "Bundles storage is missing." }, 503);
    }

    let items;
    try {
      items = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const result = validateCatalog(items);
    if (!result.ok) {
      return json({ error: result.error }, 400);
    }

    await env.BUNDLES.put(
      "catalog",
      JSON.stringify(result.clean)
    );

    return json({
      ok: true,
      bundles: result.clean
    });
  }

  // ADMIN: SAVE AGENT BUNDLE CATALOG
  if (path === "/api/admin/agent-bundles" && method === "PUT") {
    if (!await requireAdmin(request, env)) {
      return json(
        { error: "Tafadhali ingia tena." },
        401
      );
    }

    if (!env.BUNDLES) {
      return json(
        { error: "Agent price storage is missing." },
        503
      );
    }

    let items;
    try {
      items = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const result = validateCatalog(items);
    if (!result.ok) {
      return json({ error: result.error }, 400);
    }

    await env.BUNDLES.put(
      "agent_catalog",
      JSON.stringify(result.clean)
    );

    return json({
      ok: true,
      bundles: result.clean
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
