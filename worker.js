
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json" }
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
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(value)
  );
  return base64url(signature);
}

async function makeToken(secret) {
  const payload = base64url(new TextEncoder().encode(JSON.stringify({
    admin: true,
    exp: Date.now() + 12 * 60 * 60 * 1000
  })));
  return payload + "." + await sign(payload, secret);
}

async function checkToken(request, secret) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "");
  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const expected = await sign(parts[0], secret);
  if (parts[1] !== expected) return false;

  try {
    const payload = JSON.parse(
      atob(parts[0].replace(/-/g, "+").replace(/_/g, "/"))
    );
    return payload.admin === true && payload.exp > Date.now();
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // Public menu
      if (path === "/api/menu" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT id, name, price, category, available FROM menu ORDER BY id DESC"
        ).all();
        return response(result.results || []);
      }

      // Admin login
      if (path === "/api/login" && request.method === "POST") {
        const body = await request.json();

        if (!env.ADMIN_PASSWORD || !env.AUTH_SECRET) {
          return response({ error: "Server secrets not configured" }, 500);
        }

        if (body.password !== env.ADMIN_PASSWORD) {
          return response({ error: "Incorrect password" }, 401);
        }

        const token = await makeToken(env.AUTH_SECRET);
        return response({ success: true, token });
      }

      // All remaining API routes require admin login
      const authorized = await checkToken(request, env.AUTH_SECRET || "");
      if (!authorized) {
        return response({ error: "Admin login required" }, 401);
      }

      // Add menu item
      if (path === "/api/menu" && request.method === "POST") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const category = String(body.category || "").trim();
        const price = Number(body.price);

        if (!name || name.length > 100 ||
            !["drinks", "snacks", "juices"].includes(category) ||
            !Number.isInteger(price) || price < 0 || price > 100000) {
          return response({ error: "Invalid menu details" }, 400);
        }

        const result = await env.DB.prepare(
          "INSERT INTO menu (name, price, category, available) VALUES (?, ?, ?, 1)"
        ).bind(name, price, category).run();

        return response({ success: true, id: result.meta.last_row_id });
      }

      // Edit menu item
      const match = path.match(/^\/api\/menu\/(\d+)$/);
      if (match && request.method === "PUT") {
        const id = Number(match[1]);
        const body = await request.json();
        const name = String(body.name || "").trim();
        const category = String(body.category || "").trim();
        const price = Number(body.price);

        if (!name || name.length > 100 ||
            !["drinks", "snacks", "juices"].includes(category) ||
            !Number.isInteger(price) || price < 0 || price > 100000) {
          return response({ error: "Invalid menu details" }, 400);
        }

        await env.DB.prepare(
          "UPDATE menu SET name = ?, price = ?, category = ? WHERE id = ?"
        ).bind(name, price, category, id).run();

        return response({ success: true });
      }

      // Change availability
      if (match && request.method === "PATCH") {
        const id = Number(match[1]);
        const body = await request.json();
        const available = body.available ? 1 : 0;

        await env.DB.prepare(
          "UPDATE menu SET available = ? WHERE id = ?"
        ).bind(available, id).run();

        return response({ success: true });
      }

      // Delete menu item
      if (match && request.method === "DELETE") {
        const id = Number(match[1]);

        await env.DB.prepare(
          "DELETE FROM menu WHERE id = ?"
        ).bind(id).run();

        return response({ success: true });
      }

      return response({ error: "Not found" }, 404);

    } catch (error) {
      return response({ error: "Server error" }, 500);
    }
  }
};
