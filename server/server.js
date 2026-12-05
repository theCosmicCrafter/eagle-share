// LAN Gallery — zero-dependency Node gallery server.
// Runs inside the Eagle plugin (serviceMode) or standalone via `node server.js`.
'use strict';
/* eslint-disable no-control-regex */

const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { URL } = require('url');

const BROWSER_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'avif', 'apng']);
const MIME = {
    jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif',
    webp: 'image/webp', svg: 'image/svg+xml', bmp: 'image/bmp', avif: 'image/avif',
    apng: 'image/apng', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime',
    json: 'application/json', html: 'text/html; charset=utf-8', txt: 'text/plain; charset=utf-8',
};

const VIRTUAL_IFACE = /vpn|wireguard|wintun|tap|tunnel|proton|tailscale|zerotier|virtual|vmware|virtualbox|hyper-v|docker|loopback|pseudo/i;

function lanIP() {
    const rank = a => a.startsWith('192.168.') ? 0 : a.startsWith('10.') ? 1 : 2;
    const cands = [];
    for (const [name, list] of Object.entries(os.networkInterfaces())) {
        if (VIRTUAL_IFACE.test(name)) continue;
        for (const ni of (list || [])) {
            if (ni.family === 'IPv4' && !ni.internal &&
                (/^192\.168\./.test(ni.address) || /^10\./.test(ni.address) ||
                 /^172\.(1[6-9]|2\d|3[01])\./.test(ni.address))) {
                cands.push(ni.address);
            }
        }
    }
    cands.sort((a, b) => rank(a) - rank(b));
    return cands[0] || '127.0.0.1';
}

function stripBOM(s) { return s.charCodeAt(0) === 0xFEFF ? s.slice(1) : s; }
function readJSON(p) { return fsp.readFile(p, 'utf8').then(t => JSON.parse(stripBOM(t))); }
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
const yieldLoop = () => new Promise(r => setImmediate(r));

function folderMap(folders) {
    const fmap = {};
    const walk = (nodes, parent, p) => {
        for (const n of nodes || []) {
            const full = p ? p + '/' + (n.name || '') : (n.name || '');
            fmap[n.id] = { name: n.name, parent, path: full };
            walk(n.children, n.id, full);
        }
    };
    walk(folders, null, '');
    return fmap;
}

function descendants(fid, fmap) {
    const ids = new Set([fid]);
    let grew = true;
    while (grew) {
        grew = false;
        for (const [k, v] of Object.entries(fmap)) {
            if (!ids.has(k) && v.parent && ids.has(v.parent)) { ids.add(k); grew = true; }
        }
    }
    return ids;
}


// ---------- PIN hashing (shared by gallery and plugin service) ----------
const PBKDF2_ITERATIONS = 100000;
function safeEqualStr(a, b) {
    const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
    if (ba.length !== bb.length) return false;
    try { return crypto.timingSafeEqual(ba, bb); } catch (e) { return false; }
}
function hashPin(pin) {
    const salt = crypto.randomBytes(16).toString('base64url');
    const digest = crypto.pbkdf2Sync(String(pin), salt, PBKDF2_ITERATIONS, 32, 'sha256').toString('base64url');
    return 'pbkdf2$sha256$' + PBKDF2_ITERATIONS + '$' + salt + '$' + digest;
}
function verifyPinHash(pin, stored) {
    const parts = String(stored || '').split('$');
    if (parts.length !== 5 || parts[0] !== 'pbkdf2') return false;
    const [, algo, it, salt, expected] = parts;
    try {
        const actual = crypto.pbkdf2Sync(String(pin), salt, Number(it), 32, algo).toString('base64url');
        return safeEqualStr(actual, expected);
    } catch (e) { return false; }
}

function createGallery(opts) {
    const state = {
        items: new Map(), folders: [], fmap: {},
        scanning: false, progress: 0, running: false,
        startedAt: 0, libraryPath: '', error: null,
    };
    const cfg = {
        port: opts.port || 8321,
        pinHash: '',
        blocked: [],
        dataDir: opts.dataDir || process.cwd(),
        eagleApiBase: opts.eagleApiBase || process.env.EAGLE_BASE_URL || 'http://localhost:41595',
        eagleToken: opts.eagleToken || process.env.EAGLE_TOKEN || '',
        getLibraryPath: opts.getLibraryPath || (() => opts.libraryPath),
    };
    // Cache files are isolated per library: the filename and the payload both
    // carry a stable identifier derived from the resolved library path, so a
    // cache written for one library can never be served for another.
    let server = null, watchTimer = null, rescanTimer = null, lastRescan = 0;

    // Per-installation secret backing the library id HMAC and auth tokens.
    // Provided by the plugin service (its control credential); standalone runs
    // generate an ephemeral one.
    const secret = (typeof opts.secret === 'string' && opts.secret.length >= 32)
        ? opts.secret
        : crypto.randomBytes(24).toString('hex');

    // Path comparison key, ported from eagle-media-preview-server: Eagle
    // reports the same library with or without a trailing separator, and
    // macOS/Windows filesystems are case-insensitive by default — normalize
    // per platform instead of lowercasing everywhere (wrong on Linux).
    function libraryPathKey(p) {
        const trimmed = String(p || '').trim().replace(/[\\/]+$/, '');
        if (!trimmed) return '';
        const seps = process.platform === 'win32' ? trimmed.replace(/\//g, '\\') : trimmed;
        return (process.platform === 'darwin' || process.platform === 'win32') ? seps.toLowerCase() : seps;
    }

    // Opaque, per-install id: keyed HMAC means the cache filename reveals
    // nothing about the library path and cannot be precomputed by anyone
    // without the installation secret.
    function libraryId(libPath) {
        const key = libraryPathKey(path.resolve(String(libPath || '')));
        return crypto.createHmac('sha256', secret).update(key).digest('hex').slice(0, 24);
    }
    function cacheFileFor(id) { return path.join(cfg.dataDir, 'index_cache_' + id + '.json'); }
    const cacheFile = () => cacheFileFor(libraryId(state.libraryPath));

    async function loadFolderTree() {
        try { return (await readJSON(path.join(lib(''), 'metadata.json'))).folders || []; }
        catch (e) { return []; }
    }
    function lib(sub) { return path.join(state.libraryPath, sub); }

    async function scan() {
        const items = new Map();
        const imagesDir = lib('images');
        let dirs;
        try {
            dirs = (await fsp.readdir(imagesDir, { withFileTypes: true }))
                .filter(d => d.isDirectory() && d.name.endsWith('.info'));
        } catch (e) { state.error = 'readdir images: ' + e.message; return items; }
        let n = 0;
        for (const d of dirs) {
            state.progress = ++n;
            if (n % 64 === 0) await yieldLoop();   // keep Eagle's UI responsive
            const dirPath = path.join(imagesDir, d.name);
            let m;
            try { m = await readJSON(path.join(dirPath, 'metadata.json')); }
            catch (e) { continue; }
            if (m.isDeleted) continue;
            // ids are used in URLs and client-side markup — anything outside a
            // strict charset is a corrupted or hostile metadata file; skip it
            const rawId = m.id || d.name.slice(0, -5);
            if (!/^[A-Za-z0-9_-]{1,64}$/.test(rawId)) continue;
            const iid = rawId;
            let asset = null, thumb = null;
            try {
                // noise files (macOS .DS_Store, Windows Thumbs.db/desktop.ini)
                // must never be picked as the item's asset; prefer the file
                // whose extension matches the metadata's declared ext
                const extWanted = String(m.ext || '').toLowerCase();
                const files = [];
                for (const f of await fsp.readdir(dirPath, { withFileTypes: true })) {
                    if (!f.isFile()) continue;
                    if (f.name.endsWith('_thumbnail.png')) { thumb = f.name; continue; }
                    if (f.name === 'metadata.json' || f.name.endsWith('.bak')) continue;
                    if (f.name.startsWith('.') || /^(thumbs\.db|desktop\.ini)$/i.test(f.name)) continue;
                    files.push(f.name);
                }
                asset = files.find(f => path.extname(f).slice(1).toLowerCase() === extWanted) || files[0] || null;
            } catch (e) {}
            items.set(iid, {
                id: iid, name: m.name || iid, ext: m.ext || '',
                tags: m.tags || [], folders: m.folders || [],
                annotation: m.annotation || '', w: m.width || 0, h: m.height || 0,
                animated: !!m.animated,
                mtime: m.modificationTime || m.mtime || 0,
                asset, thumb,
            });
        }
        return items;
    }

    let scanPromise = null;
    async function rescan() {
        if (state.scanning) return scanPromise;
        state.scanning = true; state.progress = 0; state.error = null;
        scanPromise = (async () => {
        try {
            const items = await scan();
            const folders = await loadFolderTree();
            state.items = items; state.folders = folders;
            state.fmap = folderMap(folders);
            try {
                // atomic write: a crash mid-write must not leave a torn cache
                // that fails validation and forces a full rescan next start
                const tmp = cacheFile() + '.tmp';
                await fsp.writeFile(tmp, JSON.stringify({
                    libraryId: libraryId(state.libraryPath),
                    libraryPath: path.resolve(state.libraryPath),
                    items: [...items.values()],
                }));
                await fsp.rename(tmp, cacheFile());
            } catch (e) {}
        } finally { state.scanning = false; }
        })().catch(() => {});
        return scanPromise;
    }

    async function loadCache() {
        try {
            const data = JSON.parse(stripBOM(await fsp.readFile(cacheFile(), 'utf8')));
            // validate provenance: a cache is only ever served for the exact
            // library that wrote it — never across a library switch
            if (!data || data.libraryId !== libraryId(state.libraryPath)) return false;
            if (path.resolve(String(data.libraryPath || '')) !== path.resolve(state.libraryPath)) return false;
            state.items = new Map((data.items || []).map(it => [it.id, it]));
            state.folders = await loadFolderTree();
            state.fmap = folderMap(state.folders);
            return state.items.size > 0;
        } catch (e) { return false; }
    }

    function needRescan() {
        try {
            const mt = fs.statSync(lib('mtime.json')).mtimeMs;
            const ct = fs.statSync(cacheFile()).mtimeMs;
            return mt > ct;
        } catch (e) { return true; }
    }

    // Drop every index_cache*.json that does not belong to the current
    // library so stale per-library caches never survive a switch.
    async function pruneForeignCaches() {
        try {
            const keep = path.basename(cacheFile());
            for (const f of await fsp.readdir(cfg.dataDir)) {
                if (/^index_cache.*\.json$/.test(f) && f !== keep) {
                    try { await fsp.unlink(path.join(cfg.dataDir, f)); } catch (e) {}
                }
            }
        } catch (e) {}
    }

    function watchLibrary() {
        clearInterval(watchTimer);
        watchTimer = setInterval(() => {
            if (needRescan() && !state.scanning) {
                clearTimeout(rescanTimer);
                rescanTimer = setTimeout(rescan, 3000);
            }
        }, 10000);
        watchTimer.unref && watchTimer.unref();
    }

    // ---------- auth ----------
    // Patterns adapted from eagle-media-preview-server (store-approved):
    // PIN is never stored or compared in plaintext — only a PBKDF2 hash.
    // Sessions are HMAC-signed, expiring tokens tied to the PIN version, so
    // changing the PIN invalidates every outstanding session.
    const SESSION_MAX_AGE_MS = 7 * 24 * 3600 * 1000;
    const verifyPin = verifyPinHash;
    // migrate plaintext opts.pin -> hash; plaintext never at rest beyond this
    cfg.pinHash = typeof opts.pinHash === 'string' && opts.pinHash ? opts.pinHash
        : (opts.pin ? hashPin(opts.pin) : '');
    function setPin(pin) { cfg.pinHash = pin ? hashPin(pin) : ''; }
    function hasPin() { return !!cfg.pinHash; }
    // session tokens are keyed on the install secret and versioned by the PIN
    // hash, so a PIN change revokes everything implicitly
    function pinVersion() { return crypto.createHash('sha256').update(cfg.pinHash).digest('hex').slice(0, 16); }
    function sessionSig(payload) { return crypto.createHmac('sha256', secret).update(payload).digest('base64url'); }
    function makeSession() {
        const payload = Buffer.from(JSON.stringify({ e: Date.now() + SESSION_MAX_AGE_MS, v: pinVersion() })).toString('base64url');
        return payload + '.' + sessionSig(payload);
    }
    function verifySession(token) {
        const parts = String(token || '').split('.');
        if (parts.length !== 2) return false;
        if (!safeEqualStr(sessionSig(parts[0]), parts[1])) return false;
        try {
            const s = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
            if (!Number.isFinite(s.e) || s.e <= Date.now()) return false;
            return s.v === pinVersion();
        } catch (e) { return false; }
    }
    function authed(req) {
        if (!hasPin()) return true;
        // session cookie only — the review criteria flag credentials in URLs,
        // so there is deliberately no ?pin= fallback
        const c = req.headers.cookie || '';
        const m = c.match(/(?:^|;\s*)esh=([A-Za-z0-9_\-\.]+)/);
        return !!(m && verifySession(m[1]));
    }
    function isLocal(req) {
        const a = req.socket.remoteAddress || '';
        return a === '127.0.0.1' || a === '::1' || a === '::ffff:127.0.0.1';
    }

    // failed-PIN throttling: 5 failures inside 10 minutes blocks the client
    // IP for 15 minutes — a 4-6 digit PIN is otherwise trivially brute-forced
    // over the LAN
    const LOGIN_WINDOW_MS = 10 * 60 * 1000, LOGIN_MAX_FAILS = 5, LOGIN_BLOCK_MS = 15 * 60 * 1000;
    const loginFails = new Map();
    function clientIp(req) {
        return String(req.socket.remoteAddress || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
    }
    function loginBlocked(ip) {
        const f = loginFails.get(ip);
        return !!(f && f.blockedUntil && f.blockedUntil > Date.now());
    }
    function recordLoginFail(ip) {
        const now = Date.now();
        // bound memory: drop stale entries once the map grows past a LAN's scale
        if (loginFails.size > 500) {
            for (const [k, v] of loginFails)
                if ((!v.blockedUntil || v.blockedUntil < now) && now - v.firstAt > LOGIN_WINDOW_MS) loginFails.delete(k);
        }
        let f = loginFails.get(ip);
        if (!f || now - f.firstAt > LOGIN_WINDOW_MS) f = { count: 0, firstAt: now, blockedUntil: 0 };
        f.count++;
        if (f.count >= LOGIN_MAX_FAILS) f.blockedUntil = now + LOGIN_BLOCK_MS;
        loginFails.set(ip, f);
        accessLog('login_fail', { ip, count: f.count });
    }
    function recordLoginSuccess(ip) { loginFails.delete(ip); }

    // persistent IP/CIDR blocklist (cfg.blocked); loopback entries refused so
    // the host machine can never lock itself out
    const { BlockList, isIP } = require('net');
    function normalizeBlocked(entry) {
        const text = String(entry || '').trim().toLowerCase();
        const [addr, prefix, extra] = text.split('/');
        if (!addr || extra !== undefined || !isIP(addr)) return null;
        const family = isIP(addr);
        const maxPrefix = family === 4 ? 32 : 128;
        const p = prefix === undefined ? maxPrefix : Number(prefix);
        if (!Number.isInteger(p) || p < 0 || p > maxPrefix) return null;
        if (family === 4 && (p <= 8 || addr.startsWith('127.'))) return null;
        if (family === 6 && (addr === '::1' || p === 0)) return null;
        return { addr, prefix: p, family };
    }
    let blockMatcher = null;
    function rebuildBlocklist() {
        const entries = Array.isArray(cfg.blocked) ? cfg.blocked : [];
        const list = new BlockList();
        let n = 0;
        for (const e of entries) {
            const b = normalizeBlocked(e);
            if (!b) continue;
            const type = b.family === 6 ? 'ipv6' : 'ipv4';
            if (b.prefix === (b.family === 4 ? 32 : 128)) list.addAddress(b.addr, type);
            else list.addSubnet(b.addr, b.prefix, type);
            n++;
        }
        blockMatcher = n ? (ip) => {
            const fam = isIP(ip);
            return fam ? list.check(ip, fam === 6 ? 'ipv6' : 'ipv4') : false;
        } : null;
    }
    cfg.blocked = Array.isArray(opts.blocked) ? opts.blocked : [];
    rebuildBlocklist();

    // privacy-preserving access log: auth failures and uploads, never file names
    const ACCESS_LOG_MAX = 512 * 1024;
    function accessLog(event, fields) {
        try {
            const lp = path.join(cfg.dataDir, 'access.log');
            const line = JSON.stringify(Object.assign({ t: new Date().toISOString(), event }, fields || {})) + '\n';
            // bounded growth: rotate once past the cap, keep a single .old
            try {
                if (fs.statSync(lp).size > ACCESS_LOG_MAX)
                    fs.renameSync(lp, lp + '.old');
            } catch (e) {}
            fs.appendFile(lp, line, () => {});
        } catch (e) {}
    }

    // state-changing requests from a browser must be same-origin: an attacker
    // page always carries its own Origin, which never matches our Host
    function originOK(req) {
        const origin = req.headers.origin;
        if (!origin || origin === 'null') return true;
        try {
            return new URL(origin).host.toLowerCase() === String(req.headers.host || '').toLowerCase();
        } catch (e) { return false; }
    }

    // ---------- responses ----------
    function json(res, obj, code) {
        const b = JSON.stringify(obj);
        res.writeHead(code || 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(b);
    }
    function sendFile(req, res, fp, opts2) {
        fs.stat(fp, (err, st) => {
            if (err || !st.isFile()) { res.writeHead(404); res.end('not found'); return; }
            const ext = path.extname(fp).slice(1).toLowerCase();
            const h = {
                'Content-Type': MIME[ext] || 'application/octet-stream',
                'X-Content-Type-Options': 'nosniff',
                // media files (SVG especially) get a fully locked-down CSP so no
                // script can ever execute in the gallery origin; the gallery HTML
                // itself needs its inline styles/scripts, so it gets a self-only
                // policy with inline allowances instead of none
                'Content-Security-Policy': ext === 'html'
                    ? "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'"
                    : "default-src 'none'",
                // media bytes never change once imported — let browsers cache
                // them instead of refetching every thumbnail on every scroll
                'Cache-Control': ext === 'html' ? 'no-store' : 'private, max-age=86400',
                'Accept-Ranges': 'bytes',
            };
            if (opts2 && opts2.dl) {
                // RFC 5987: ASCII fallback plus UTF-8 filename* — without this,
                // non-ASCII (e.g. CJK) download names arrive garbled
                const ascii = String(opts2.dl).replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
                h['Content-Disposition'] = 'attachment; filename="' + ascii + '"; filename*=UTF-8\'\'' + encodeURIComponent(opts2.dl);
            }
            // Range support: browsers require it to seek video/audio, and some
            // refuse to play large media at all without Accept-Ranges
            let start = 0, end = st.size - 1, code = 200;
            const rng = req && req.headers ? req.headers.range : null;
            if (rng) {
                const mm = /^bytes=(\d*)-(\d*)$/.exec(String(rng).trim());
                if (mm && (mm[1] !== '' || mm[2] !== '')) {
                    if (mm[1] === '') {           // suffix: last N bytes
                        const n = parseInt(mm[2], 10);
                        start = Math.max(0, st.size - n);
                    } else {
                        start = parseInt(mm[1], 10);
                        if (mm[2] !== '') end = Math.min(parseInt(mm[2], 10), end);
                    }
                    if (start > end || start >= st.size) {
                        res.writeHead(416, { 'Content-Range': 'bytes */' + st.size });
                        res.end(); return;
                    }
                    code = 206;
                    h['Content-Range'] = 'bytes ' + start + '-' + end + '/' + st.size;
                }
            }
            h['Content-Length'] = end - start + 1;
            res.writeHead(code, h);
            if (req && req.method === 'HEAD') { res.end(); return; }
            fs.createReadStream(fp, { start, end }).pipe(res);
        });
    }
    function readBody(req, res, cb) {
        let body = '', n = 0, over = false;
        req.on('data', d => {
            n += d.length;
            if (n > 16384) { over = true; return; }   // drain, keep the socket alive
            body += d;
        });
        req.on('end', () => {
            if (over) { json(res, { error: 'too large' }, 413); return; }
            cb(body);
        });
    }
    const okHosts = () => {
        const b = server && server.address() ? server.address().address : '';
        return new Set([b, 'localhost', '127.0.0.1', '::1', os.hostname().toLowerCase()]);
    };
    function hostOK(req) {
        const raw = req.headers.host;
        if (!raw) return true;
        const h = raw.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
        return okHosts().has(h);
    }
    const itemDir = iid => path.join(lib('images'), iid + '.info');
    function serveGallery(req, res) {
        sendFile(req, res, path.join(__dirname, 'gallery.html'));
    }

    // ---------- upload (two-way: LAN device -> host vault) ----------
    // Design adapted from eagle-media-preview-server's upload.cts: stream to a
    // random temp file, hand the path to Eagle's local REST API
    // (/api/v2/item/add), keep the file briefly because Eagle may still be
    // reading it after answering.
    const MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024;
    const MAX_CONCURRENT_UPLOADS = 4;
    let activeUploads = 0;
    const UPLOAD_IDLE_TIMEOUT_MS = 60 * 1000;
    const UPLOAD_RETENTION_MS = 15 * 60 * 1000;
    const uploadDir = () => path.join(os.tmpdir(), 'lan-gallery-uploads');

    async function sweepUploads() {
        try {
            for (const f of await fsp.readdir(uploadDir())) {
                try {
                    const st = await fsp.stat(path.join(uploadDir(), f));
                    if (Date.now() - st.mtimeMs >= UPLOAD_RETENTION_MS)
                        await fsp.rm(path.join(uploadDir(), f), { force: true });
                } catch (e) {}
            }
        } catch (e) {}
    }

    function parseUpload(u, req) {
        const len = String(req.headers['content-length'] || '');
        if (!/^\d+$/.test(len)) throw Object.assign(new Error('Content-Length required'), { status: 411 });
        const size = Number(len);
        if (size === 0) throw Object.assign(new Error('empty file'), { status: 400 });
        if (size > MAX_UPLOAD_BYTES) throw Object.assign(new Error('file too large (max 2 GB)'), { status: 413 });
        let name = String(u.searchParams.get('name') || '').split(/[\\/]/).pop()
            .replace(/[\u0000-\u001f\u007f]/g, '').trim();
        if (!name) throw Object.assign(new Error('file name required'), { status: 400 });
        if (name.length > 255) throw Object.assign(new Error('file name too long'), { status: 400 });
        const ext = path.extname(name);
        const validExt = /^\.[A-Za-z0-9]{1,16}$/.test(ext) ? ext.toLowerCase() : '';
        return {
            ext: validExt,
            name: (validExt ? name.slice(0, -ext.length).trim() : name) || name,
            size,
            folderId: String(u.searchParams.get('folderId') || '').trim(),
            tags: u.searchParams.getAll('tag').map(t => String(t).trim()).filter(Boolean).slice(0, 20),
        };
    }

    async function receiveUpload(req, ext) {
        await fsp.mkdir(uploadDir(), { recursive: true, mode: 0o700 });
        const fp = path.join(uploadDir(), crypto.randomBytes(16).toString('hex') + ext);
        req.setTimeout(UPLOAD_IDLE_TIMEOUT_MS, () => req.destroy(Object.assign(new Error('upload stalled'), { status: 408 })));
        try {
            await require('stream/promises').pipeline(req, fs.createWriteStream(fp, { flags: 'wx', mode: 0o600 }));
            return fp;
        } catch (e) {
            await fsp.rm(fp, { force: true }).catch(() => {});
            throw e;
        }
    }

    async function eagleApi(pathname, body) {
        const url = new URL(cfg.eagleApiBase.replace(/\/+$/, '') + pathname);
        if (cfg.eagleToken) url.searchParams.set('token', cfg.eagleToken);
        const r = await fetch(url.toString(), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(30000),
        });
        const j = await r.json().catch(() => null);
        if (!r.ok || !j || j.status !== 'success')
            throw new Error((j && j.message) || ('Eagle API HTTP ' + r.status));
        return j.data;
    }

    async function handleUpload(req, res, u) {
        // uploads write into the host vault, so they always require a PIN
        // session — with no PIN set, uploads stay off entirely
        if (!hasPin()) return json(res, { error: 'uploads require a PIN — set one in the control panel' }, 403);
        if (!authed(req)) return json(res, { error: 'auth', pinRequired: true }, 401);
        // cap concurrent uploads: each can be up to 2 GB streamed to the host's
        // temp disk, so unbounded parallel drops are a disk-fill DoS on the host
        if (activeUploads >= MAX_CONCURRENT_UPLOADS)
            return json(res, { error: 'too many uploads in progress — retry shortly' }, 429);
        let up;
        try { up = parseUpload(u, req); }
        catch (e) { return json(res, { error: e.message }, e.status || 400); }
        activeUploads++;
        res.on('close', () => { activeUploads = Math.max(0, activeUploads - 1); });
        sweepUploads();
        const libBefore = libraryPathKey(state.libraryPath);
        let fp;
        try {
            fp = await receiveUpload(req, up.ext);
        } catch (e) {
            accessLog('upload_fail', { ip: clientIp(req), reason: 'receive' });
            return json(res, { error: 'unable to save upload' }, 500);
        }
        try {
            // a library switch mid-upload must not put the file in the wrong vault
            if (libraryPathKey(cfg.getLibraryPath() || '') !== libBefore)
                throw new Error('library switched during upload');
            const body = { path: fp, name: up.name };
            if (up.folderId) body.folders = [up.folderId];
            if (up.tags.length) body.tags = up.tags;
            const added = await eagleApi('/api/v2/item/add', body);
            accessLog('upload', { ip: clientIp(req), ext: up.ext.slice(1), size: up.size, itemId: added && added.id ? String(added.id) : '' });
            // imported file should appear in the gallery promptly
            setTimeout(() => { lastRescan = 0; rescan(); }, 4000);
            json(res, { ok: true, name: up.name }, 201);
        } catch (e) {
            await fsp.rm(fp, { force: true }).catch(() => {});
            accessLog('upload_fail', { ip: clientIp(req), reason: e.message.slice(0, 120) });
            json(res, { error: 'import failed: ' + e.message }, 502);
        }
    }
    const LOGIN_PAGE = `<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>LAN Gallery</title><style>body{background:#1c1c1e;color:#eee;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}form{background:#262628;padding:32px;border-radius:12px;text-align:center}input{padding:10px;border-radius:8px;border:1px solid #3a3a3d;background:#1c1c1e;color:#eee;font-size:16px;width:180px}button{margin-left:8px;padding:10px 20px;border:0;border-radius:8px;background:#4f8ef7;color:#fff;font-size:15px}.err{color:#f66;margin-top:12px;font-size:13px}</style></head><body><form method=POST action="/login"><h3>LAN Gallery</h3><input name=pin type=password placeholder=PIN autofocus><button>Open</button>{ERR}</form></body></html>`;

    async function route(req, res) {
        const u = new URL(req.url, 'http://x');
        const p = u.pathname;

        // DNS-rebinding guard: only answer requests addressed to our bind IP
        // (or loopback/hostname). A foreign Host header = cross-origin page
        // rebinding to the LAN — reject before anything else.
        if (!hostOK(req)) { res.writeHead(421); res.end('misdirected'); return; }

        // persistent blocklist — checked before any route logic
        if (blockMatcher && blockMatcher(clientIp(req))) { res.writeHead(403); res.end('blocked'); return; }

        // every state-changing method must be same-origin when a browser
        // Origin is present — cross-origin pages can never write
        if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !originOK(req)) {
            res.writeHead(403); res.end('forbidden origin'); return;
        }

        if (p === '/login' && req.method === 'POST') {
            const ip = clientIp(req);
            if (loginBlocked(ip)) {
                res.writeHead(429, { 'Content-Type': 'text/html' });
                res.end(LOGIN_PAGE.replace('{ERR}', '<div class=err>Too many attempts — try again later</div>'));
                return;
            }
            readBody(req, res, body => {
                const pin = new URLSearchParams(body).get('pin') || '';
                if (hasPin() && verifyPin(pin, cfg.pinHash)) {
                    recordLoginSuccess(ip);
                    res.writeHead(302, { 'Set-Cookie': 'esh=' + makeSession() + '; Path=/; HttpOnly; SameSite=Lax', Location: '/' });
                    res.end();
                } else {
                    recordLoginFail(ip);
                    res.writeHead(401, { 'Content-Type': 'text/html' });
                    res.end(LOGIN_PAGE.replace('{ERR}', '<div class=err>Wrong PIN</div>'));
                }
            });
            return;
        }

        if (!authed(req) && p !== '/api/status') {
            if (p.startsWith('/api/')) { json(res, { error: 'auth', pinRequired: true }, 401); return; }
            if (p === '/' || p === '') {
                res.writeHead(200, { 'Content-Type': 'text/html' });
                res.end(LOGIN_PAGE.replace('{ERR}', ''));
                return;
            }
            res.writeHead(401); res.end('auth required'); return;
        }

        if (p === '/' || p === '') return serveGallery(req, res);

        if (p === '/api/meta') {
            const tagCounts = {};
            for (const it of state.items.values())
                for (const t of it.tags) tagCounts[t] = (tagCounts[t] || 0) + 1;
            const fmapPaths = {};
            for (const [k, v] of Object.entries(state.fmap)) fmapPaths[k] = v.path;
            return json(res, {
                total: state.items.size, scanning: state.scanning,
                progress: state.progress, folders: state.folders, fmap: fmapPaths,
                tags: Object.entries(tagCounts).sort((a, b) => b[1] - a[1]),
            });
        }

        if (p === '/api/items') {
            const q = (u.searchParams.get('q') || '').toLowerCase().trim();
            const tag = u.searchParams.get('tag') || '';
            const folder = u.searchParams.get('folder') || '';
            let offset = Math.max(0, parseInt(u.searchParams.get('offset')) || 0);
            let limit = Math.min(300, Math.max(1, parseInt(u.searchParams.get('limit')) || 120));
            const fset = folder ? descendants(folder, state.fmap) : null;
            const out = [];
            for (const it of state.items.values()) {
                if (tag && !it.tags.includes(tag)) continue;
                if (fset && !it.folders.some(f => fset.has(f))) continue;
                if (q && !it.name.toLowerCase().includes(q) && !it.annotation.toLowerCase().includes(q)) continue;
                out.push(it);
            }
            out.sort((a, b) => b.mtime - a.mtime);
            return json(res, { total: out.length, offset, items: out.slice(offset, offset + limit) });
        }

        if (p === '/api/status') {
            if (hasPin() && !authed(req))
                return json(res, { running: true, pinRequired: true });
            return json(res, {
                running: true, library: state.libraryPath, libraryName: path.basename(state.libraryPath, '.library'),
                total: state.items.size, scanning: state.scanning, progress: state.progress,
                startedAt: state.startedAt, uptime: state.startedAt ? Date.now() - state.startedAt : 0,
                pinRequired: hasPin(), port: cfg.port, error: state.error,
            });
        }

        if (p === '/api/rescan') {
            if (req.method !== 'POST') return json(res, { error: 'method' }, 405);
            if (Date.now() - lastRescan < 30000)
                return json(res, { ok: true, throttled: true, scanning: state.scanning });
            lastRescan = Date.now();
            rescan();
            return json(res, { ok: true, scanning: true });
        }

        if (p === '/api/config') {
            // the PIN is the only credential, so it must never be changeable
            // by the people it gates: a viewer who knows the PIN could
            // otherwise clear it and open the vault to the whole LAN. Writes
            // are loopback-only (the host machine); reads stay PIN-gated.
            if (req.method !== 'GET' && !isLocal(req))
                return json(res, { error: 'configuration is host-only' }, 403);
            if (!isLocal(req) && !(hasPin() && authed(req)))
                return json(res, { error: 'forbidden' }, 403);
            if (req.method === 'GET') return json(res, { port: cfg.port, pinSet: hasPin(), enabled: true });
            if (req.method === 'POST') {
                readBody(req, res, async body => {
                    try {
                        const j = JSON.parse(body || '{}');
                        if (typeof j.pin === 'string') setPin(j.pin);
                        if (Array.isArray(j.blocked)) { cfg.blocked = j.blocked.map(String); rebuildBlocklist(); }
                        if (typeof j.port === 'number' && j.port !== cfg.port && j.port > 0 && j.port < 65536) {
                            cfg.port = j.port;
                            if (server) { await stop(); await start(); }
                        }
                        if (opts.onConfig) opts.onConfig({ port: cfg.port, pinHash: cfg.pinHash, blocked: cfg.blocked });
                        json(res, { ok: true, port: cfg.port, pinSet: hasPin() });
                    } catch (e) { json(res, { error: e.message }, 400); }
                });
                return;
            }
        }

        if (p === '/api/upload') {
            if (req.method !== 'POST') return json(res, { error: 'method' }, 405);
            await handleUpload(req, res, u);
            return;
        }

        const m = p.match(/^\/(thumb|img|dl)\/([A-Za-z0-9_-]{1,64})$/);
        if (m) {
            const it = state.items.get(m[2]);
            const d = itemDir(m[2]);
            if (!it || !fs.existsSync(d)) { res.writeHead(404); res.end('not found'); return; }
            if (m[1] === 'thumb') {
                if (it.thumb) return sendFile(req, res, path.join(d, it.thumb));
                if (it.asset && BROWSER_EXTS.has(it.ext.toLowerCase())) return sendFile(req, res, path.join(d, it.asset));
            } else if (m[1] === 'img') {
                if (it.asset) return sendFile(req, res, path.join(d, it.asset));
            } else if (m[1] === 'dl') {
                if (it.asset) return sendFile(req, res, path.join(d, it.asset), { dl: it.name + '.' + it.ext });
            }
            res.writeHead(404); res.end('not found'); return;
        }

        res.writeHead(404); res.end('not found');
    }

    async function start() {
        if (server) return { already: true };
        state.libraryPath = cfg.getLibraryPath();
        if (!state.libraryPath) throw new Error('no library path');
        // Never serve a previous library's index: wipe in-memory state first,
        // then repopulate only from a validated same-library cache or a scan.
        state.items = new Map(); state.folders = []; state.fmap = {};
        await pruneForeignCaches();
        const had = await loadCache();
        const bound = lanIP();
        server = http.createServer((req, res) => {
            route(req, res).catch(e => { try { res.writeHead(500); res.end('error'); } catch (_) {} });
        });
        await new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(cfg.port, bound, () => { server.off('error', reject); resolve(); });
        });
        state.running = true; state.startedAt = Date.now();
        if (!had) state.items = new Map();  // no valid cache: serve nothing until the scan lands
        if (!had || needRescan()) rescan();
        watchLibrary();
        return { url: 'http://' + bound + ':' + cfg.port, cached: had };
    }

    async function stop() {
        clearInterval(watchTimer);
        // cancel a debounced rescan and wait out any in-flight scan — plugin
        // shutdown must not leave directory handles open on the library
        clearTimeout(rescanTimer);
        if (scanPromise) await scanPromise;
        if (server) { const s = server; server = null; await new Promise(r => s.close(r)); }
        state.running = false;
    }

    function status() {
        return {
            running: state.running, port: cfg.port, total: state.items.size,
            scanning: state.scanning, progress: state.progress,
            pinSet: hasPin(), libraryPath: state.libraryPath,
        };
    }

    return { start, stop, status, rescan, cfg, setPin, verifyPin: (pin) => verifyPin(pin, cfg.pinHash) };
}

module.exports = { createGallery, lanIP, hashPin, verifyPinHash };

if (require.main === module) {
    const libPath = process.argv[2];
    const port = parseInt(process.argv[3]) || 8321;
    const g = createGallery({ libraryPath: libPath, port, dataDir: process.cwd() });
    g.start().then(r => console.log('serving', JSON.stringify(r))).catch(e => { console.error(e.message); process.exit(1); });
}
