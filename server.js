// PowerHub relay — deploy this on a host with a fixed outbound IP, then add that
// IP to the allowlist of your PowerHub API client.
// Env: TESLA_CLIENT_ID, TESLA_CLIENT_SECRET, RELAY_KEY, PORT (optional).
import { createServer } from "node:http";

const BASE = "https://gridlogic-api.sn.tesla.services/v2";
const TOKEN_URL = "https://gridlogic-api.sn.tesla.services/v1/auth/token";
const { TESLA_CLIENT_ID, TESLA_CLIENT_SECRET, RELAY_KEY, PORT = 8080 } = process.env;

const tokens = new Map();

async function accessToken(clientId, clientSecret) {
  const cached = tokens.get(clientId);
  if (cached && Date.now() < cached.until) return cached.token;
  const response = await fetch(TOKEN_URL, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: "Basic " + Buffer.from(`${clientId}:${clientSecret}`).toString("base64"),
    },
    body: "grant_type=client_credentials",
  });
  const raw = await response.text();
  if (!response.ok) throw new Error(`token ${response.status}: ${raw.slice(0, 300)}`);

  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new Error(`token response was not json: ${raw.slice(0, 300)}`);
  }

  const token = body?.access_token || body?.accessToken || body?.token || body?.data?.access_token;
  if (!token) throw new Error(`token response had no access token, keys: ${Object.keys(body || {}).join(",")}`);

  // Tesla's bearer JWT can die well before its stated lifetime, so keep the
  // cached copy short-lived as well as retrying on 401.
  tokens.set(clientId, {
    token,
    until: Date.now() + Math.max(60, Math.min(Number(body.expires_in) || 3600, 900) - 60) * 1000,
  });
  return token;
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
    const { path, query, client_id, client_secret } = JSON.parse(await readBody(request));
    const clientId = client_id || TESLA_CLIENT_ID;
    const clientSecret = client_secret || TESLA_CLIENT_SECRET;
    if (!clientId || !clientSecret) throw new Error("missing credentials");
    const url = new URL(BASE + path);
    for (const [key, value] of Object.entries(query ?? {})) {
      url.searchParams.set(key, String(value));
    }
    const callUpstream = async () =>
      fetch(url, {
        headers: {
          authorization: `Bearer ${await accessToken(clientId, clientSecret)}`,
          accept: "application/json",
        },
      });

    // A cached token can be revoked before its stated lifetime ends: drop it and
    // sign in again instead of failing every call until the cache expires.
    let upstream = await callUpstream();
    if (upstream.status === 401) {
      tokens.delete(clientId);
      upstream = await callUpstream();
    }
    response.writeHead(upstream.status, { "content-type": "application/json" });
    response.end(await upstream.text());
  } catch (error) {
    response.writeHead(502, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: String(error.message || error) }));
  }
}).listen(Number(PORT), () => console.log(`PowerHub relay listening on ${PORT}`));
