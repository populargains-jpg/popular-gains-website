
const COOKIE_NAME = "pg_admin_session";
const AGENT_COOKIE_NAME = "pg_agent_session";

const SESSION_TTL = 60 * 60 * 8;
const AGENT_SESSION_TTL = 60 * 60 * 8;

const ALLOWED_NETWORKS = ["Vodacom", "Yas", "Airtel", "Halotel"];
const ORDER_LIMIT = 500;

const ORDER_STATUSES = [
  "Pending",
  "Processing",
  "Completed",
  "Cancelled"
];

const DEFAULT_PAYMENT_SETTINGS = {
  recipientName: "Ramadhan Kalolo",
  methods: [
    { id: "halopesa", name: "HaloPesa", number: "0617732757", enabled: true },
    { id: "mixx", name: "Mixx by Yas", number: "0650732757", enabled: true },
    { id: "airtel", name: "Airtel Money – Lipa Namba", number: "14166390", enabled: true },
    { id: "mpesa", name: "M-Pesa – Lipa Namba", number: "354-776-760", enabled: true }
  ]
};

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
  const aa = new TextEncoder().encode(String(a));
  const bb = new TextEncoder().encode(String(b));

  if (aa.length !== bb.length) return false;

  let diff = 0;
  for (let i = 0; i < aa.length; i++) diff |= aa[i] ^ bb[i];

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
  if (!secret) return false;

  const cookieHeader = request.headers.get("Cookie") || "";

  const match = cookieHeader
    .split(";")
    .map(x => x.trim())
    .find(x => x.startsWith(cookieName + "="));

  if (!match) return false;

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

  const expected = await sign(parts[0], secret);
  if (!safeEqual(parts[1], expected)) return false;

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

    return Number(payload.exp) > Math.floor(Date.now() / 1000);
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

// PAYMENT SETTINGS

async function readPaymentSettings(env) {
  const fallback = {
    recipientName: DEFAULT_PAYMENT_SETTINGS.recipientName,
    methods: DEFAULT_PAYMENT_SETTINGS.methods.map(item => ({ ...item }))
  };

  try {
    const raw = await env.BUNDLES.get("payment_settings");
    if (!raw) return fallback;

    const saved = JSON.parse(raw);

    if (
      !saved ||
      typeof saved.recipientName !== "string" ||
      !Array.isArray(saved.methods)
    ) {
      return fallback;
    }

    const methods = saved.methods
      .filter(item =>
        item &&
        typeof item.id === "string" &&
        typeof item.name === "string" &&
        typeof item.number === "string" &&
        typeof item.enabled === "boolean"
      )
      .map(item => ({
        id: item.id,
        name: item.name,
        number: item.number,
        enabled: item.enabled
      }));

    if (!methods.length) return fallback;

    return {
      recipientName: saved.recipientName,
      methods
    };
  } catch {
    return fallback;
  }
}

async function getSelectedPayment(env, paymentMethodId) {
  const settings = await readPaymentSettings(env);

  return settings.methods.find(item =>
    item.id === String(paymentMethodId || "") &&
    item.enabled === true
  ) || null;
}

// ORDERS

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

async function saveOrder(env, order) {
  const orders = await readOrders(env);
  orders.unshift(order);

  await env.ORDERS.put(
    "orders",
    JSON.stringify(orders.slice(0, ORDER_LIMIT))
  );
}

// BUNDLE VALIDATION

function validateCatalog(items) {
  // Inakubali array au object yenye bundles array.
  const list = Array.isArray(items)
    ? items
    : (items && Array.isArray(items.bundles) ? items.bundles : null);

  if (!Array.isArray(list) || list.length > 300) {
    return { ok: false, error: "Orodha ya vifurushi si sahihi." };
  }

  const clean = [];
  const ids = new Set();

  for (const item of list) {
    if (!item || typeof item !== "object") {
      return { ok: false, error: "Kuna kifurushi kisicho sahihi." };
    }

    const network = String(item.network || "").trim();
    const bundle = String(item.bundle || "").trim();
    const price = Number(item.price);
    const id = String(item.id || crypto.randomUUID());

    if (
      !ALLOWED_NETWORKS.includes(network) ||
      !bundle ||
      bundle.length > 40 ||
      !Number.isFinite(price) ||
      price < 0 ||
      price > 100000000 ||
      !id ||
      id.length > 100 ||
      ids.has(id)
    ) {
      return { ok: false, error: "Kagua mtandao, kifurushi, ID na bei." };
    }

    ids.add(id);
    clean.push({
      id,
      network,
      bundle,
      price: Math.round(price)
    });
  }

  return { ok: true, clean };
}

// ORDER VALIDATION

function validateOrderDetails(body) {
  if (!body || typeof body !== "object") {
    return { ok: false, error: "Taarifa za oda si sahihi." };
  }

  const network = String(body.network || "").trim();
  const bundle = String(body.bundle || "").trim();

  const phone = String(body.phone || "")
    .replace(/[\s()-]/g, "");

  const customerName = String(body.customerName || "")
    .trim()
    .slice(0, 60);

  if (
    !ALLOWED_NETWORKS.includes(network) ||
    !bundle ||
    bundle.length > 40 ||
    !/^\+?[0-9]{7,15}$/.test(phone)
  ) {
    return {
      ok: false,
      error: "Kagua mtandao, kifurushi na namba ya simu."
    };
  }

  return {
    ok: true,
    network,
    bundle,
    phone,
    customerName
  };
}

function paymentMessage(order) {
  return [
    "NJIA YA MALIPO: " + order.paymentMethod,
    "Jina la mpokeaji: " + order.paymentRecipient,
    "Namba ya malipo: " + order.paymentNumber
  ];
}

function createWhatsAppUrl(order) {
  const message = [
    "HABARI POPULAR GAINS, NAOMBA KUAGIZA:",
    "Oda: " + order.id,
    "Aina ya oda: " + order.orderType,
    "Jina: " + (order.customerName || "—"),
    "Namba ya kupokea: " + order.phone,
    "Mtandao: " + order.network,
    "Kifurushi: " + order.bundle,
    "Bei: TSh " + order.price.toLocaleString("en-US"),
    ...paymentMessage(order),
    "Nitatuma picha ya risiti hapa."
  ].join("\n");

  return "https://wa.me/255675732757?text=" +
    encodeURIComponent(message);
}

// PAYMENT SETTINGS VALIDATION
// Inaruhusu njia 1 hadi 30, zenye ID tofauti.

function validatePaymentSettings(body) {
  if (!body || typeof body !== "object") {
    return { ok: false, error: "Taarifa za malipo si sahihi." };
  }

  const recipientName = String(body.recipientName || "").trim();

  if (
    !recipientName ||
    recipientName.length > 80 ||
    !Array.isArray(body.methods) ||
    body.methods.length < 1 ||
    body.methods.length > 30
  ) {
    return {
      ok: false,
      error: "Weka jina la mpokeaji na angalau njia moja ya malipo (zisizozidi 30)."
    };
  }

  const cleanMethods = [];
  const ids = new Set();

  for (const item of body.methods) {
    if (!item || typeof item !== "object") {
      return { ok: false, error: "Njia ya malipo si sahihi." };
    }

    const id = String(item.id || "").trim();
    const name = String(item.name || "").trim();
    const number = String(item.number || "").trim();

    if (
      !/^[a-zA-Z0-9_-]{2,60}$/.test(id) ||
      !name ||
      name.length > 60 ||
      !number ||
      number.length > 60 ||
      typeof item.enabled !== "boolean" ||
      ids.has(id)
    ) {
      return {
        ok: false,
        error: "Kagua ID, jina, namba na hali ya kila njia ya malipo."
      };
    }

    ids.add(id);

    cleanMethods.push({
      id,
      name,
      number,
      enabled: item.enabled
    });
  }

  if (!cleanMethods.some(item => item.enabled)) {
    return {
      ok: false,
      error: "Lazima kuwe na angalau njia moja ya malipo iliyo enabled."
    };
  }

  return {
    ok: true,
    settings: {
      recipientName,
      methods: cleanMethods
    }
  };
}

// MAIN API ROUTER

async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // CONFIG CHECK

  if (path === "/api/config-check" && method === "GET") {
    return json({
      adminPassword: Boolean(env.ADMIN_PASSWORD),
      agentPassword: Boolean(env.AGENT_PASSWORD),
      sessionSecret: Boolean(env.SESSION_SECRET),
      bundles: Boolean(env.BUNDLES),
      orders: Boolean(env.ORDERS)
    });
  }

  // PUBLIC CUSTOMER BUNDLES

  if (path === "/api/bundles" && method === "GET") {
    return json(await readBundles(env), 200, {
      "cache-control": "no-store"
    });
  }

  // PUBLIC PAYMENT SETTINGS

  if (path === "/api/payment-settings" && method === "GET") {
    const settings = await readPaymentSettings(env);

    return json({
      recipientName: settings.recipientName,
      methods: settings.methods.filter(item => item.enabled)
    });
  }

  // ADMIN LOGIN

  if (path === "/api/login" && method === "POST") {
    if (
      !env.ADMIN_PASSWORD ||
      !env.SESSION_SECRET ||
      !env.BUNDLES
    ) {
      return json({
        error: "Admin secrets or KV binding are not configured."
      }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    if (!safeEqual(
      String(body.password || ""),
      env.ADMIN_PASSWORD
    )) {
      return json({ error: "Password si sahihi." }, 401);
    }

    const token = await makeSession(
      env.SESSION_SECRET,
      SESSION_TTL
    );

    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(COOKIE_NAME, token, SESSION_TTL)
      }
    );
  }

  // ADMIN LOGOUT

  if (path === "/api/logout" && method === "POST") {
    return json(
      { ok: true },
      200,
      { "set-cookie": cookie(COOKIE_NAME, "", 0) }
    );
  }

  // ADMIN SESSION

  if (path === "/api/admin/session" && method === "GET") {
    return json({
      authenticated: await requireAdmin(request, env)
    });
  }

  // SAVE CUSTOMER BUNDLES

  if (path === "/api/admin/bundles" && method === "PUT") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const result = validateCatalog(body);

    if (!result.ok) return json({ error: result.error }, 400);

    await env.BUNDLES.put("catalog", JSON.stringify(result.clean));

    return json({
      ok: true,
      bundles: result.clean
    });
  }

  // AGENT LOGIN

  if (path === "/api/agent/login" && method === "POST") {
    if (!env.AGENT_PASSWORD || !env.SESSION_SECRET) {
      return json({
        error: "Agent password or session secret is not configured."
      }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa si sahihi." }, 400);
    }

    if (!safeEqual(
      String(body.password || ""),
      env.AGENT_PASSWORD
    )) {
      return json({ error: "Agent password si sahihi." }, 401);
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
        "set-cookie": cookie(AGENT_COOKIE_NAME, "", 0)
      }
    );
  }

  // AGENT SESSION

  if (path === "/api/agent/session" && method === "GET") {
    return json({
      authenticated: await requireAgent(request, env)
    });
  }

  // AGENT BUNDLES

  if (path === "/api/agent-bundles" && method === "GET") {
    if (!await requireAgent(request, env)) {
      return json({
        error: "Ingia kwanza kwa Agent Password."
      }, 401);
    }

    return json(await readAgentBundles(env));
  }

  // ADMIN VIEW AGENT BUNDLES

  if (path === "/api/admin/agent-bundles" && method === "GET") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    return json(await readAgentBundles(env));
  }

  // ADMIN SAVE AGENT BUNDLES

  if (path === "/api/admin/agent-bundles" && method === "PUT") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const result = validateCatalog(body);

    if (!result.ok) return json({ error: result.error }, 400);

    await env.BUNDLES.put(
      "agent_catalog",
      JSON.stringify(result.clean)
    );

    return json({
      ok: true,
      bundles: result.clean
    });
  }

  // ADMIN GET PAYMENT SETTINGS

  if (path === "/api/admin/payment-settings" && method === "GET") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    return json(await readPaymentSettings(env));
  }

  // ADMIN SAVE PAYMENT SETTINGS

  if (path === "/api/admin/payment-settings" && method === "PUT") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Data si sahihi." }, 400);
    }

    const result = validatePaymentSettings(body);

    if (!result.ok) {
      return json({ error: result.error }, 400);
    }

    await env.BUNDLES.put(
      "payment_settings",
      JSON.stringify(result.settings)
    );

    return json({
      ok: true,
      settings: result.settings
    });
  }

  // CUSTOMER ORDER

  if (path === "/api/orders" && method === "POST") {
    if (!env.ORDERS || !env.BUNDLES) {
      return json({
        error: "Order storage is not configured."
      }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa za oda si sahihi." }, 400);
    }

    const details = validateOrderDetails(body);
    if (!details.ok) return json({ error: details.error }, 400);

    const payment = await getSelectedPayment(
      env,
      body.paymentMethodId
    );

    if (!payment) {
      return json({
        error: "Tafadhali chagua njia sahihi ya malipo."
      }, 400);
    }

    const settings = await readPaymentSettings(env);
    const catalog = await readBundles(env);

    const selected = catalog.find(item =>
      item.network === details.network &&
      item.bundle === details.bundle
    );

    if (!selected) {
      return json({
        error: "Kifurushi hakipatikani tena. Refresh ukurasa ujaribu tena."
      }, 409);
    }

    const order = {
      id: crypto.randomUUID(),
      orderType: "CUSTOMER",
      customerName: details.customerName,
      phone: details.phone,
      network: details.network,
      bundle: details.bundle,
      price: Number(selected.price),
      paymentMethod: payment.name,
      paymentMethodId: payment.id,
      paymentRecipient: settings.recipientName,
      paymentNumber: payment.number,
      status: "Pending",
      createdAt: new Date().toISOString()
    };

    await saveOrder(env, order);

    return json({
      ok: true,
      order: {
        id: order.id,
        status: order.status,
        price: order.price,
        paymentMethod: order.paymentMethod,
        paymentNumber: order.paymentNumber
      },
      whatsappUrl: createWhatsAppUrl(order)
    });
  }

  // AGENT ORDER

  if (path === "/api/agent-orders" && method === "POST") {
    if (!await requireAgent(request, env)) {
      return json({
        error: "Ingia kwanza kwa Agent Password."
      }, 401);
    }

    if (!env.ORDERS || !env.BUNDLES) {
      return json({
        error: "Agent order storage is not configured."
      }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa za oda si sahihi." }, 400);
    }

    const details = validateOrderDetails(body);
    if (!details.ok) return json({ error: details.error }, 400);

    const payment = await getSelectedPayment(
      env,
      body.paymentMethodId
    );

    if (!payment) {
      return json({
        error: "Tafadhali chagua njia sahihi ya malipo."
      }, 400);
    }

    const settings = await readPaymentSettings(env);
    const catalog = await readAgentBundles(env);

    const selected = catalog.find(item =>
      item.network === details.network &&
      item.bundle === details.bundle
    );

    if (!selected) {
      return json({
        error: "Kifurushi cha agent hakipatikani tena."
      }, 409);
    }

    const order = {
      id: crypto.randomUUID(),
      orderType: "AGENT",
      customerName: details.customerName,
      phone: details.phone,
      network: details.network,
      bundle: details.bundle,
      price: Number(selected.price),
      paymentMethod: payment.name,
      paymentMethodId: payment.id,
      paymentRecipient: settings.recipientName,
      paymentNumber: payment.number,
      status: "Pending",
      createdAt: new Date().toISOString()
    };

    await saveOrder(env, order);

    return json({
      ok: true,
      order: {
        id: order.id,
        status: order.status,
        price: order.price,
        paymentMethod: order.paymentMethod,
        paymentNumber: order.paymentNumber
      },
      whatsappUrl: createWhatsAppUrl(order)
    });
  }

  // ADMIN VIEW ORDERS

  if (path === "/api/admin/orders" && method === "GET") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    if (!env.ORDERS) {
      return json({ error: "Orders KV haijaunganishwa." }, 503);
    }

    return json(await readOrders(env));
  }

  // ADMIN UPDATE ORDER STATUS

  if (path === "/api/admin/orders" && method === "PATCH") {
    if (!await requireAdmin(request, env)) {
      return json({ error: "Tafadhali ingia tena." }, 401);
    }

    if (!env.ORDERS) {
      return json({ error: "Orders KV haijaunganishwa." }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Taarifa si sahihi." }, 400);
    }

    const id = String(body.id || "");
    const status = String(body.status || "");

    if (!id || !ORDER_STATUSES.includes(status)) {
      return json({
        error: "Oda au status si sahihi."
      }, 400);
    }

    const orders = await readOrders(env);
    const index = orders.findIndex(order => order.id === id);

    if (index === -1) {
      return json({ error: "Oda haijapatikana." }, 404);
    }

    orders[index] = {
      ...orders[index],
      status,
      updatedAt: new Date().toISOString()
    };

    await env.ORDERS.put(
      "orders",
      JSON.stringify(orders.slice(0, ORDER_LIMIT))
    );

    return json({
      ok: true,
      order: orders[index]
    });
  }

  return json({
    error: "API endpoint haijapatikana."
  }, 404);
}

// WORKER ENTRY POINT

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      try {
        return await api(request, env);
      } catch (error) {
        console.error("API ERROR:", error);

        return json({
          error: "Hitilafu ya server. Jaribu tena."
        }, 500);
      }
    }

    if (!env.ASSETS) {
      return new Response("Website assets binding haipo.", {
        status: 500
      });
    }

    return env.ASSETS.fetch(request);
  }
};
