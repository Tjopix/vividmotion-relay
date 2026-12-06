const http = require("http");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 8080;
const MAX_MSG_BYTES = 16384;
const rooms = new Map();

const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("VividMotion Relay OK\n");
});

const wss = new WebSocketServer({ server });

wss.on("connection", (ws, req) => {
  const url = new URL(req.url || "/", "http://localhost");
  const room = (url.searchParams.get("room") || "default")
    .replace(/[^a-zA-Z0-9_\-]/g, "")
    .slice(0, 32) || "default";

  if (!rooms.has(room)) rooms.set(room, new Set());
  const peers = rooms.get(room);
  peers.add(ws);

  ws.on("message", (data, isBinary) => {
    if (isBinary) return;
    const text = data.toString("utf8");
    if (text.length > MAX_MSG_BYTES) return;
    for (const peer of peers) {
      if (peer !== ws && peer.readyState === 1) {
        try { peer.send(text); } catch (_) {}
      }
    }
  });

  const cleanup = () => {
    peers.delete(ws);
    if (peers.size === 0) rooms.delete(room);
  };
  ws.on("close", cleanup);
  ws.on("error", cleanup);
});

server.listen(PORT, () => {
  console.log(`VividMotion Relay listening on port ${PORT}`);
});
