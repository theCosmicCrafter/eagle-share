// LAN Gallery — service context.
// Owns: config.json, the gallery server (via server/server.js), and a
// loopback-only control plane the panel (and nothing else) talks to.
// Runs headless in serviceMode; also runs inside the panel window where it
// fail-softs (control port already bound) — the panel drives via fetch().
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { createGallery, lanIP, hashPin } = require('../server/server.js');

const CTRL_PORT = 8320;
const cfg = { enabled: false, port: 8321, pinHash: '', ctrlPort: CTRL_PORT, blocked: [], eagleToken: '', eagleApiBase: '' };
let pluginDir = null;
let gallery = null;
let externalUrl = null;   // another server already owns the gallery port
let libPath = null;

function configPath() { return path.join(pluginDir || process.cwd(), 'config.json'); }

function tokenPath() { return path.join(pluginDir || process.cwd(), '.ctrl-token'); }

function loadConfig() {
    try { Object.assign(cfg, JSON.parse(fs.readFileSync(configPath(), 'utf8'))); }
    catch (e) {}
    // migrate legacy plaintext PINs to PBKDF2 hashes; plaintext never persists
    let migrated = false;
    if (typeof cfg.pin === 'string' && cfg.pin) {
        cfg.pinHash = hashPin(cfg.pin);
        migrated = true;
    }
    if ('pin' in cfg) { delete cfg.pin; migrated = true; }
    if (migrated) saveConfig();
    // Unpredictable per-installation control credential. Lives only in the
    // .ctrl-token file on disk (never in config.json, never served over HTTP)
    // and is required on every control-plane request. Both the service
    // context and the panel read the same file, so they share it; an
    // attacker-controlled web page cannot know it.
    ensureToken();
    // hand it to panel.js running in this same JS realm (the panel page
    // includes js/service.js as a script tag)
    try { globalThis.ES_CTRL_TOKEN = cfg.ctrlToken; } catch (e) {}
}

function validToken(t) { return typeof t === 'string' && t.length >= 32; }

function ensureToken() {
    if (validToken(cfg.ctrlToken)) return;
    try {
        const t = fs.readFileSync(tokenPath(), 'utf8').trim();
        if (validToken(t)) { cfg.ctrlToken = t; return; }
    } catch (e) {}
    // atomic create-or-fail: if the service context and the panel bootstrap
    // race each other, exactly one wins and the loser adopts the winner's token
    const cand = crypto.randomBytes(24).toString('hex');
    let fd = null;
    try {
        fd = fs.openSync(tokenPath(), 'wx', 0o600);
        fs.writeSync(fd, cand);
        fs.closeSync(fd); fd = null;
        cfg.ctrlToken = cand;
    } catch (e) {
        if (fd !== null) { try { fs.closeSync(fd); } catch (_) {} }
        try { cfg.ctrlToken = fs.readFileSync(tokenPath(), 'utf8').trim(); }
        catch (_) { cfg.ctrlToken = cand; }
    }
}

function saveConfig() {
    try {
        const out = Object.assign({}, cfg);
        delete out.ctrlToken;   // credential stays in .ctrl-token only
        // atomic write: the service and panel contexts can save concurrently,
        // and a torn config would silently reset the PIN and port
        const tmp = configPath() + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(out, null, 2));
        fs.renameSync(tmp, configPath());
    } catch (e) {}
}

function getLibraryPath() {
    try { return libPath || (typeof eagle !== 'undefined' && eagle.library && eagle.library.path) || null; }
    catch (e) { return libPath; }
}

function probeExternal(port, cb) {
    // Any HTTP response = port occupied. Ours if /api/status reports running
    // (node build) or /api/meta returns the gallery shape (python build).
    const hit = (p, done) => {
        const req = http.get({ host: lanIP(), port, path: p, timeout: 1500 }, res => {
            let b = '';
            res.on('data', d => b += d);
            res.on('end', () => done(b));
        });
        req.on('timeout', () => { req.destroy(); done(null); });
        req.on('error', () => done(null));
    };
    hit('/api/status', b => {
        if (b === null) return cb(null, { occupied: false });
        try { if (JSON.parse(b).running) return cb(null, { occupied: true, ours: true }); } catch (e) {}
        hit('/api/meta', b2 => {
            if (b2 === null) return cb(null, { occupied: true, ours: false });
            try {
                const j = JSON.parse(b2);
                if (typeof j.total === 'number' && Array.isArray(j.folders))
                    return cb(null, { occupied: true, ours: true });
            } catch (e) {}
            cb(null, { occupied: true, ours: false });
        });
    });
}

async function startGallery() {
    externalUrl = null;
    if (gallery && gallery.status().running) return { ok: true, already: true };
    // port-conflict check — maybe the standalone service (or another
    // instance) already serves this port
    const probe = await new Promise(r => probeExternal(cfg.port, (e, j) => r(j)));
    if (probe && probe.occupied) {
        if (probe.ours) {
            externalUrl = 'http://' + lanIP() + ':' + cfg.port;
            return { ok: true, external: true, url: externalUrl };
        }
        return { ok: false, error: 'port ' + cfg.port + ' is in use by another application' };
    }
    if (!gallery) {
        gallery = createGallery({
            port: cfg.port, pinHash: cfg.pinHash, blocked: cfg.blocked,
            secret: cfg.ctrlToken,
            eagleToken: cfg.eagleToken, eagleApiBase: cfg.eagleApiBase || undefined,
            dataDir: pluginDir || process.cwd(),
            getLibraryPath,
            onConfig: c => {
                cfg.pinHash = c.pinHash; cfg.port = c.port;
                if (Array.isArray(c.blocked)) cfg.blocked = c.blocked;
                saveConfig();
            },
        });
    } else {
        gallery.cfg.port = cfg.port; gallery.cfg.pinHash = cfg.pinHash;
        gallery.cfg.eagleToken = cfg.eagleToken;
        if (cfg.eagleApiBase) gallery.cfg.eagleApiBase = cfg.eagleApiBase;
    }
    try {
        const r = await gallery.start();
        return { ok: true, url: r.url };
    } catch (e) {
        return { ok: false, error: e.message };
    }
}

async function stopGallery() {
    externalUrl = null;
    if (gallery) await gallery.stop();
    return { ok: true };
}

function statusPayload() {
    const g = gallery ? gallery.status() : {};
    return {
        enabled: cfg.enabled,
        running: !!(g.running),
        external: !!externalUrl,
        url: externalUrl || (g.running ? 'http://' + lanIP() + ':' + g.port : null),
        lanIP: lanIP(),
        port: cfg.port, pinSet: !!(g.pinSet || cfg.pinHash),
        libraryPath: getLibraryPath(),
        libraryName: (() => { try { return eagle.library.name; } catch (e) { return null; } })(),
        total: g.total || 0, scanning: !!g.scanning, progress: g.progress || 0,
        error: null,
    };
}

function tokenOK(req) {
    const t = req.headers['x-es-ctrl-token'];
    if (typeof t !== 'string' || t.length !== cfg.ctrlToken.length) return false;
    try { return crypto.timingSafeEqual(Buffer.from(t), Buffer.from(cfg.ctrlToken)); }
    catch (e) { return false; }
}

function ctrlAuth(req) {
    // Host allowlist: the control plane is loopback-only. A DNS-rebinding
    // attack arrives with the attacker's hostname in Host — reject anything
    // that is not literal loopback before any other processing.
    const host = String(req.headers.host || '').replace(/^\[|\](:\d+)?$/g, '').split(':')[0].toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') return false;
    // Origin: the plugin panel sends no Origin (or 'null'); browsers on an
    // attacker page send the attacker origin — reject any foreign value.
    const origin = req.headers.origin;
    if (origin && origin !== 'null') {
        try {
            const oh = new URL(origin).hostname.toLowerCase();
            if (oh !== '127.0.0.1' && oh !== 'localhost' && oh !== '::1') return false;
        } catch (e) { return false; }
    }
    // custom header (forces a CORS preflight we never grant) plus the
    // unpredictable installation token — required on every request, GET too
    if (req.headers['x-es-ctrl'] !== '1') return false;
    return tokenOK(req);
}

function ctrlRoute(req, res) {
    const send = (o, c) => {
        res.writeHead(c || 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(o));
    };
    if (!ctrlAuth(req)) return send({ error: 'forbidden' }, 403);
    const u = new URL(req.url, 'http://x');
    if (req.method === 'GET' && u.pathname === '/control/status') return send(statusPayload());
    if (req.method === 'POST') {
        let body = '', n = 0;
        req.on('data', d => {
            n += d.length;
            if (n > 16384) { req.destroy(); return; }
            body += d;
        });
        req.on('end', async () => {
            let j = {};
            try { j = JSON.parse(body || '{}'); } catch (e) {}
            if (u.pathname === '/control/start') {
                cfg.enabled = true; saveConfig();
                return send(await startGallery());
            }
            if (u.pathname === '/control/stop') {
                cfg.enabled = false; saveConfig();
                return send(await stopGallery());
            }
            if (u.pathname === '/control/config') {
                let restart = false;
                if (typeof j.port === 'number' && j.port > 0 && j.port < 65536 && j.port !== cfg.port) {
                    cfg.port = j.port; restart = cfg.enabled;
                }
                if (typeof j.pin === 'string') {
                    // hash immediately — the plaintext never reaches disk or memory state
                    cfg.pinHash = j.pin ? hashPin(j.pin) : '';
                    if (gallery) gallery.cfg.pinHash = cfg.pinHash;
                }
                if (typeof j.eagleToken === 'string') {
                    cfg.eagleToken = j.eagleToken;
                    if (gallery) gallery.cfg.eagleToken = j.eagleToken;
                }
                if (Array.isArray(j.blocked)) {
                    cfg.blocked = j.blocked.map(String);
                    if (gallery) { gallery.cfg.blocked = cfg.blocked; }
                }
                saveConfig();
                if (restart) { await stopGallery(); await startGallery(); }
                return send({ ok: true });
            }
            send({ error: 'unknown' }, 404);
        });
        return;
    }
    send({ error: 'unknown' }, 404);
}

function boot() {
    loadConfig();
    // loopback-only control plane — never reachable off this machine
    const ctrl = http.createServer(ctrlRoute);
    ctrl.on('error', () => { /* window context: service context already owns it */ });
    ctrl.listen(CTRL_PORT, '127.0.0.1');
    if (ctrl.address()) { /* bound */ }
    if (cfg.enabled) {
        startGallery().then(() => {}).catch(() => {});
    }
    if (typeof eagle !== 'undefined' && eagle.onLibraryChanged) {
        try {
            eagle.onLibraryChanged(() => {
                libPath = null;
                if (gallery && gallery.status().running) {
                    stopGallery().then(() => startGallery());
                }
            });
        } catch (e) {}
    }
    if (typeof eagle !== 'undefined' && eagle.onPluginBeforeExit) {
        try { eagle.onPluginBeforeExit(() => { if (gallery) gallery.stop(); }); } catch (e) {}
    }
}

if (typeof eagle !== 'undefined' && eagle.onPluginCreate) {
    eagle.onPluginCreate(plugin => {
        try { pluginDir = plugin && plugin.path ? plugin.path : pluginDir; } catch (e) {}
        try { libPath = eagle.library.path; } catch (e) {}
        boot();
    });
} else {
    boot();
}
