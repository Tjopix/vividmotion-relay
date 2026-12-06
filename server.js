/**
 * VividMotion Hardened Free WebSocket Relay (Render.com / Node.js)
 * Security & Anti-Abuse Protections:
 * - Per-IP connection cap (blocks connection-flood / RAM exhaustion)
 * - Global connection & room caps
 * - Per-client token-bucket rate limiter (blocks emote spam / message floods, auto-kicks abusers)
 * - Strict JSON schema validation + UUID spoofing protection (sender can only broadcast for their own UUID)
 * - WebSocket payload size limit (maxPayload) + dead-socket ping/pong reaper
 */

const http = require("http");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 8080;
const MAX_MSG_BYTES = 8192;
const MAX_CONNS_PER_IP = 5;
const MAX_TOTAL_CONNS = 500;
const MAX_ROOM_SIZE = 100;

// Rate limit: max 4 msgs/sec sustained, burst up to 10; 20 violations -> kick
const RATE_REFILL_PER_SEC = 4;
const RATE_BURST = 10;
const MAX_VIOLATIONS = 20;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_TYPES = new Set(["emote", "eyes", "hello"]);

/** @type {Map<string, Set<import("ws").WebSocket>>} */
const rooms = new Map();
/** @type {Map<string, number>} */
const ipCounts = new Map();
let totalConns = 0;

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.length > 0) {
    return fwd.split(",")[0].trim();
  }
  return req.socket.remoteAddress || "unknown";
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("VividMotion Relay OK\n");
});

const wss = new WebSocketServer({
  server,
  maxPayload: MAX_MSG_BYTES,
});

wss.on("connection", (ws, req) => {
  const ip = getClientIp(req);
  const ipCount = ipCounts.get(ip) || 0;

  if (totalConns >= MAX_TOTAL_CONNS || ipCount >= MAX_CONNS_PER_IP) {
    ws.close(1008, "Too many connections");
    return;
  }

  const url = new URL(req.url || "/", "http://localhost");
  const room = (url.searchParams.get("room") || "default")
    .replace(/[^a-zA-Z0-9_\-]/g, "")
    .slice(0, 32) || "default";
  const claimedUuid = (url.searchParams.get("uuid") || "").trim();

  if (!UUID_RE.test(claimedUuid)) {
    ws.close(1008, "Invalid UUID");
    return;
  }

  if (!rooms.has(room)) rooms.set(room, new Set());
  const peers = rooms.get(room);
  if (peers.size >= MAX_ROOM_SIZE) {
    ws.close(1008, "Room full");
    return;
  }

  totalConns++;
  ipCounts.set(ip, ipCount + 1);
  peers.add(ws);

  // Per-socket state
  let tokens = RATE_BURST;
  let lastRefill = Date.now();
  let violations = 0;
  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;

    // Token-bucket rate limiter
    const now = Date.now();
    const elapsedSec = (now - lastRefill) / 1000;
    if (elapsedSec > 0) {
      tokens = Math.min(RATE_BURST, tokens + elapsedSec * RATE_REFILL_PER_SEC);
      lastRefill = now;
    }
    if (tokens < 1) {
      violations++;
      if (violations >= MAX_VIOLATIONS) {
        ws.close(1008, "Rate limit exceeded");
      }
      return;
    }
    tokens -= 1;

    const text = data.toString("utf8");
    if (text.length > MAX_MSG_BYTES) return;

    // Validate JSON schema & prevent UUID spoofing
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object") return;
    if (!ALLOWED_TYPES.has(parsed.t)) return;
    if (typeof parsed.u !== "string" || parsed.u.toLowerCase() !== claimedUuid.toLowerCase()) {
      // Drop spoofed messages attempting to impersonate another player
      return;
    }

    for (const peer of peers) {
      if (peer !== ws && peer.readyState === 1) {
        try {
          peer.send(text);
        } catch (_) {}
      }
    }
  });

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    totalConns = Math.max(0, totalConns - 1);
    const cur = (ipCounts.get(ip) || 1) - 1;
    if (cur <= 0) ipCounts.delete(ip);
    else ipCounts.set(ip, cur);
    peers.delete(ws);
    if (peers.size === 0) rooms.delete(room);
  };

  ws.on("close", cleanup);
  ws.on("error", cleanup);
});

// Reap dead/half-open sockets every 30s
const interval = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    try {
      ws.ping();
    } catch (_) {}
  }
}, 30000);

wss.on("close", () => clearInterval(interval));

server.listen(PORT, () => {
  console.log(`VividMotion Hardened Relay listening on port ${PORT}`);
});
