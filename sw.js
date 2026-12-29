// 攔截本站請求：到 /enc/ 取密文，用瀏覽器內保存的金鑰解密後回傳。
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const TYPES = {html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8",
  json: "application/json", csv: "text/csv; charset=utf-8", txt: "text/plain; charset=utf-8", png: "image/png", jpg: "image/jpeg",
  jpeg: "image/jpeg", gif: "image/gif", svg: "image/svg+xml", webp: "image/webp", ico: "image/x-icon", pdf: "application/pdf", wasm: "application/wasm"};
let key = null;
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
function kv(mode, fn) {
  return new Promise((ok, no) => {
    const r = indexedDB.open("site-gate", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onerror = () => no(r.error);
    r.onsuccess = () => { const t = r.result.transaction("kv", mode), q = fn(t.objectStore("kv"));
      t.oncomplete = () => { r.result.close(); ok(q.result); }; t.onerror = () => no(t.error); };
  });
}
const forget = () => { key = null; return kv("readwrite", s => s.delete("key")); };
async function cipher(k, path) {
  const mac = await crypto.subtle.importKey("raw", enc.encode(k), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
  return fetch("/enc/" + hex(await crypto.subtle.sign("HMAC", mac, enc.encode(path))).slice(0, 40), {cache: "no-cache"});
}
async function decrypt(k, path, buf) {  // openssl enc 格式："Salted__" + salt + 密文；明文開頭為路徑
  const raw = new Uint8Array(buf);
  const base = await crypto.subtle.importKey("raw", enc.encode(k), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name: "PBKDF2", hash: "SHA-256", salt: raw.slice(8, 16), iterations: 1}, base, 384);
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-CBC", false, ["decrypt"]);
  const out = new Uint8Array(await crypto.subtle.decrypt({name: "AES-CBC", iv: bits.slice(32)}, aes, raw.slice(16)));
  const head = enc.encode(path + "\n");
  if (!head.every((b, i) => out[i] === b)) throw new Error("content mismatch");
  return out.slice(head.length);
}
async function handle(req, url) {
  if (url.pathname === "/logout") { await forget(); return Response.redirect("/", 302); }
  key = key || await kv("readonly", s => s.get("key"));
  if (!key) return fetch(req);
  let path = decodeURIComponent(url.pathname).slice(1);
  if (path === "" || path.endsWith("/")) path += "index.html";
  const r = await cipher(key, path);
  if (r.status === 404) {
    if ((await cipher(key, "__check__")).status === 404) { await forget(); return fetch(req); }  // 密碼已更換
    if (!/\.\w+$/.test(path) && (await cipher(key, path + "/index.html")).ok) return Response.redirect(url.pathname + "/" + url.search, 302);
    return new Response("找不到頁面", {status: 404, headers: {"Content-Type": "text/plain; charset=utf-8"}});
  }
  if (!r.ok) return r;
  const type = TYPES[path.split(".").pop().toLowerCase()] || "application/octet-stream";
  return new Response(await decrypt(key, path, await r.arrayBuffer()), {headers: {"Content-Type": type}});
}
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/enc/") || url.pathname === "/sw.js") return;
  e.respondWith(handle(e.request, url));
});
