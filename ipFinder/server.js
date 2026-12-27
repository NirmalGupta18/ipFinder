// Visitor IP logger. No packages needed: run with  ADMIN_PASSWORD=yourpassword node server.js
const http = require("http");
const fs = require("fs");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.ADMIN_PASSWORD;
const PROXY_HOPS = Number(process.env.PROXY_HOPS || 0); // proxies in front of the app
const LOG_FILE = process.env.LOG_FILE || "visits.jsonl";

if (!PASSWORD) {
  console.error("Set ADMIN_PASSWORD before starting the server.");
  process.exit(1);
}

function clientIp(req) {
  const chain = (req.headers["x-forwarded-for"] || "").split(",").map(s => s.trim()).filter(Boolean);
  // Count from the right: entries further left can be faked by the visitor.
  if (PROXY_HOPS > 0 && chain.length) return chain[Math.max(chain.length - PROXY_HOPS, 0)];
  return req.socket.remoteAddress;
}

const escapeHtml = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const hash = s => crypto.createHash("sha256").update(s).digest();

function isAdmin(req) {
  const encoded = (req.headers.authorization || "").replace(/^Basic /, "");
  const decoded = Buffer.from(encoded, "base64").toString();
  return crypto.timingSafeEqual(hash(decoded), hash("admin:" + PASSWORD));
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:900px;padding:0 1rem}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;text-align:left;word-break:break-all}</style>
${body}`);
}

http.createServer((req, res) => {
  const path = req.url.split("?")[0];

  if (path === "/") {
    const visit = { time: new Date().toISOString(), ip: clientIp(req), agent: (req.headers["user-agent"] || "").slice(0, 300) };
    fs.appendFile(LOG_FILE, JSON.stringify(visit) + "\n", err => err && console.error(err));
    return send(res, 200, "<h1>Welcome</h1><p>This site records your IP address, browser type and visit time.</p>");
  }

  if (path === "/admin") {
    if (!isAdmin(req)) return send(res, 401, "Login required", { "WWW-Authenticate": 'Basic realm="Admin"' });
    let lines = [];
    try { lines = fs.readFileSync(LOG_FILE, "utf8").trim().split("\n").filter(Boolean); } catch {}
    const rows = lines.reverse().slice(0, 500).map(line => {
      const v = JSON.parse(line);
      const time = new Date(v.time).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" });
      return `<tr><td>${escapeHtml(time)}</td><td>${escapeHtml(v.ip)}</td><td>${escapeHtml(v.agent)}</td></tr>`;
    }).join("");
    return send(res, 200, `<h1>Visits (${lines.length})</h1><table><tr><th>Time (IST)</th><th>IP address</th><th>Browser</th></tr>${rows}</table>`);
  }

  send(res, 404, "Not found");
}).listen(PORT, () => console.log(`Running on http://localhost:${PORT}  (admin page: /admin)`));
