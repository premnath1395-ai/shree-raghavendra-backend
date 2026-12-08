
const WEBSITE = "https://shree-raghavendra-website-2026.premnath1395.workers.dev";

function cors(origin) {
  if (origin !== WEBSITE) return {};
  return {
    "Access-Control-Allow-Origin": WEBSITE,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Vary": "Origin"
  };
}

function response(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers
    }
  });
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return base64url(await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(value)
  ));
}

async function makeSession(secret) {
  const payload = base64url(new TextEncoder().encode(
    JSON.stringify({ exp: Date.now() + 86400000 })
  ));
  return payload + "." + await sign(payload, secret);
}

async function validSession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/admin_session=([^;]+)/);
  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const expected = await sign(parts[0], secret);
  if (expected !== parts[1]) return false;

  try {
    const payload = JSON.parse(
      atob(parts[0].replace(/-/g, "+").replace(/_/g, "/"))
    );
    return payload.exp > Date.now();
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const headers = cors(origin);
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, { headers });
    }

    if (origin !== WEBSITE) {
      return response({ error: "Not allowed" }, 403);
    }

    try {
      if (path === "/api/menu" && method === "GET") {
        const result = await env.DB.prepare(
          "SELECT id, name, price, category FROM menu WHERE available = 1 ORDER BY id"
        ).all();
        return response(result.results, 200, headers);
      }

      if (path === "/api/login" && method === "POST") {
        const body = await request.json();
        if (!env.OWNER_PASSWORD || !env.SESSION_SECRET) {
          return response({ error: "Server setup incomplete" }, 500, headers);
        }
        if (body.password !== env.OWNER_PASSWORD) {
          return response({ error: "Wrong password" }, 401, headers);
        }

        const token = await makeSession(env.SESSION_SECRET);
        return response({ success: true }, 200, {
          ...headers,
          "Set-Cookie": `admin_session=${token}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=86400`
        });
      }

      if (path === "/api/logout" && method === "POST") {
        return response({ success: true }, 200, {
          ...headers,
          "Set-Cookie": "admin_session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0"
        });
      }

      if (path.startsWith("/api/admin/")) {
        if (!env.SESSION_SECRET ||
            !(await validSession(request, env.SESSION_SECRET))) {
          return response({ error: "Please login" }, 401, headers);
        }

        if (path === "/api/admin/menu" && method === "GET") {
          const result = await env.DB.prepare(
            "SELECT id, name, price, category, available FROM menu ORDER BY id"
          ).all();
          return response(result.results, 200, headers);
        }

        if (path === "/api/admin/menu" && method === "POST") {
          const body = await request.json();
          const name = String(body.name || "").trim();
          const category = String(body.category || "").trim();
          const price = Number(body.price);

          if (!name || !category || !Number.isInteger(price) || price < 1) {
            return response({ error: "Enter valid name, category and price" }, 400, headers);
          }

          await env.DB.prepare(
            "INSERT INTO menu (name, price, category, available) VALUES (?, ?, ?, 1)"
          ).bind(name, price, category).run();

          return response({ success: true }, 201, headers);
        }

        const match = path.match(/^\/api\/admin\/menu\/(\d+)$/);
        if (match) {
          const id = Number(match[1]);

          if (method === "PUT") {
            const body = await request.json();
            const name = String(body.name || "").trim();
            const category = String(body.category || "").trim();
            const price = Number(body.price);
            const available = body.available === false ? 0 : 1;

            if (!name || !category || !Number.isInteger(price) || price < 1) {
              return response({ error: "Enter valid name, category and price" }, 400, headers);
            }

            await env.DB.prepare(
              "UPDATE menu SET name = ?, price = ?, category = ?, available = ? WHERE id = ?"
            ).bind(name, price, category, available, id).run();

            return response({ success: true }, 200, headers);
          }

          if (method === "DELETE") {
            await env.DB.prepare("DELETE FROM menu WHERE id = ?").bind(id).run();
            return response({ success: true }, 200, headers);
          }
        }
      }

      return response({ error: "Not found" }, 404, headers);
    } catch (error) {
      return response({ error: "Server error" }, 500, headers);
    }
  }
};
