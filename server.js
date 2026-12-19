import { createServer } from "node:http";

const BASE = "https://gridlogic-api.sn.tesla.services/v2";
const TOKEN_URL = "https://gridlogic-api.sn.tesla.services/v1/auth/token";
const { TESLA_CLIENT_ID, TESLA_CLIENT_SECRET, RELAY_KEY, PORT = 8080 } = process.env;

let cachedToken = null;
let cachedUntil = 0;

async function accessToken() {
  if (cachedToken && Date.now() < cachedUntil) return cachedToken;
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization:
        "Basic " + Buffer.from(`${TESLA_CLIENT_ID}:${TESLA_CLIENT_SECRET}`).toString("base64"),
    },
    body: "grant_type=client_credentials",
  });
  if (!response.ok) throw new Error(`token ${response.status}: ${await response.text()}`);
  const body = await response.json();
  cachedToken = body.access_token;
  cachedUntil = Date.now() + Math.max(60, (Number(body.expires_in) || 3600) - 120) * 1000;
  return cachedToken;
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    let raw = "";
    request.on("data", (chunk) => (raw += chunk));
    request.on("end", () => resolve(raw));
    request.on("error", reject);
  });
}

createServer(async (request, response) => {
  if (request.method === "GET") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ ok: true }));
    return;
  }
  if (request.method !== "POST" || request.headers["x-relay-key"] !== RELAY_KEY) {
    response.writeHead(401, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "unauthorized" }));
    return;
  }

  try {
    const { path, query } = JSON.parse(await readBody(request));
    const url = new URL(BASE + path);
    for (const [key, value] of Object.entries(query ?? {})) {
      url.searchParams.set(key, String(value));
    }
    const upstream = await fetch(url, {
      headers: { authorization: `Bearer ${await accessToken()}`, accept: "application/json" },
    });
    response.writeHead(upstream.status, { "content-type": "application/json" });
    response.end(await upstream.text());
  } catch (error) {
    response.writeHead(502, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: String(error.message || error) }));
  }
}).listen(Number(PORT), () => console.log(`PowerHub relay listening on ${PORT}`));
