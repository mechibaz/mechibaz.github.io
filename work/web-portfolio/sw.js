// Decrypts the web portfolio's files on the fly. The key is derived on the password screen and
// stored in IndexedDB; without it, every request for the portfolio goes back to the password screen.
const CFG = {"salt":"6f11353ede33535bc40027114ead6d7b","iter":600000,"check":"EJgimZYStfvYU95Iyngh0/NJFV21opE5dksctWGx","base":"/work/web-portfolio/app/"};
const GATE = '/work/web-portfolio/';
const TYPES = {
  html: 'text/html; charset=utf-8', txt: 'text/plain; charset=utf-8', js: 'text/javascript', css: 'text/css',
  json: 'application/json', webp: 'image/webp', png: 'image/png', jpg: 'image/jpeg', svg: 'image/svg+xml',
  ico: 'image/x-icon', woff2: 'font/woff2', woff: 'font/woff', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime',
};

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('web-portfolio', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function readKey() {
  const db = await idb();
  const rec = await new Promise((res) => {
    const g = db.transaction('kv').objectStore('kv').get('key');
    g.onsuccess = () => res(g.result);
    g.onerror = () => res(null);
  });
  if (!rec || rec.salt !== CFG.salt || rec.expires < Date.now()) return null;
  return crypto.subtle.importKey('raw', rec.raw, 'AES-GCM', false, ['decrypt']);
}

let keyPromise = null;
self.addEventListener('message', (e) => {
  if (e.data === 'key-updated' || e.data === 'locked') keyPromise = null;
});

async function nameFor(path) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${CFG.salt}:${path}`));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32) + '.bin';
}

// Small in-memory cache so video range requests don't re-decrypt the whole file each time.
const cache = new Map();
let cached = 0;
function remember(path, buf) {
  cache.set(path, buf);
  cached += buf.byteLength;
  for (const [k, v] of cache) {
    if (cached < 160e6) break;
    cache.delete(k);
    cached -= v.byteLength;
  }
}

function logicalPath(url) {
  let p = url.pathname;
  if (p.startsWith('/img/') || p.startsWith('/video/')) p = CFG.base.slice(0, -1) + p;
  else if (!p.startsWith(CFG.base)) return null;
  if (p.endsWith('/')) p += 'index.html';
  return decodeURIComponent(p);
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== location.origin) return;
  const path = logicalPath(url);
  if (!path) return;
  event.respondWith(serve(event.request, path));
});

async function serve(request, path) {
  keyPromise ??= readKey();
  const key = await keyPromise;
  if (!key) {
    keyPromise = null;
    return request.mode === 'navigate' ? Response.redirect(GATE, 302) : new Response('Locked', { status: 401 });
  }
  let buf = cache.get(path);
  if (!buf) {
    const res = await fetch(`${GATE}enc/${await nameFor(path)}`);
    if (!res.ok) return new Response('Not found', { status: 404 });
    const data = new Uint8Array(await res.arrayBuffer());
    try {
      buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, key, data.slice(12));
    } catch {
      return request.mode === 'navigate' ? Response.redirect(GATE, 302) : new Response('Locked', { status: 401 });
    }
    if (buf.byteLength > 200e3) remember(path, buf);
  }
  const type = TYPES[path.split('.').pop().toLowerCase()] ?? 'application/octet-stream';
  const headers = { 'Content-Type': type, 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store' };
  const range = request.headers.get('Range');
  const m = range && /bytes=(\d*)-(\d*)/.exec(range);
  if (m) {
    const size = buf.byteLength;
    const start = m[1] ? Number(m[1]) : Math.max(0, size - Number(m[2]));
    const end = m[1] && m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
    return new Response(buf.slice(start, end + 1), {
      status: 206,
      headers: { ...headers, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Length': String(end - start + 1) },
    });
  }
  return new Response(buf, { status: 200, headers: { ...headers, 'Content-Length': String(buf.byteLength) } });
}
