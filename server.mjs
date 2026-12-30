import http from "node:http";
const SECRET = process.env.RELAY_SECRET || "";
const PORT = Number(process.env.PORT || 10000);
const server = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") { res.writeHead(200, {"content-type":"text/plain"}); res.end("ok"); return; }
  if (!SECRET || req.headers["x-relay-secret"] !== SECRET) { res.writeHead(403); res.end("forbidden"); return; }
  let u;
  try { u = new URL(String(req.headers["x-relay-url"])); } catch { res.writeHead(400); res.end("bad target"); return; }
  if (u.protocol !== "https:" || u.hostname !== "chatgpt.com") { res.writeHead(400); res.end("bad target"); return; }
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    const lk = k.toLowerCase();
    if (["host","connection","content-length","transfer-encoding","x-relay-url","x-relay-secret"].includes(lk)) continue;
    if (Array.isArray(v)) for (const x of v) headers.append(k, x);
    else if (v != null) headers.set(k, String(v));
  }
  const init = { method: req.method, headers, redirect: "manual" };
  if (!["GET","HEAD"].includes(req.method)) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    init.body = Buffer.concat(chunks);
  }
  try {
    const r = await fetch(u.toString(), init);
    const out = {};
    for (const [k, v] of r.headers) { if (k.toLowerCase() === "set-cookie") continue; out[k] = v; }
    const sc = typeof r.headers.getSetCookie === "function" ? r.headers.getSetCookie() : [];
    if (sc.length) out["set-cookie"] = sc;
    res.writeHead(r.status, out);
    if (!r.body) { res.end(); return; }
    const reader = r.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!res.write(Buffer.from(value))) await new Promise((resolve) => res.once("drain", resolve));
    }
    res.end();
  } catch (e) {
    res.writeHead(502, {"content-type":"text/plain"});
    res.end("relay error: " + String(e));
  }
});
server.listen(PORT, "0.0.0.0", () => console.log("relay on " + PORT));
