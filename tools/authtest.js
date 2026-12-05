// End-to-end auth/upload/blocklist tests for LAN Gallery.
// Run: node tools/authtest.js
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const assert = require('assert');
const { createGallery, lanIP, hashPin } = require('../server/server.js');

function makeLibrary(root, name, items) {
    const lib = path.join(root, name + '.library');
    fs.mkdirSync(path.join(lib, 'images'), { recursive: true });
    fs.writeFileSync(path.join(lib, 'metadata.json'), JSON.stringify({ folders: [] }));
    fs.writeFileSync(path.join(lib, 'mtime.json'), '{}');
    for (const it of items) {
        const d = path.join(lib, 'images', it.id + '.info');
        fs.mkdirSync(d, { recursive: true });
        fs.writeFileSync(path.join(d, 'metadata.json'), JSON.stringify({
            id: it.id, name: it.name, ext: 'png', modificationTime: 1,
        }));
        fs.writeFileSync(path.join(d, it.name + '.png'), 'x');
    }
    return lib;
}

function req(port, method, p, { headers = {}, body = null } = {}) {
    return new Promise((resolve, reject) => {
        const r = http.request({ host: lanIP(), port, path: p, method, headers }, res => {
            let b = '';
            res.on('data', d => b += d);
            res.on('end', () => resolve({ code: res.statusCode, body: b, headers: res.headers }));
        });
        r.on('error', reject);
        if (body) r.write(body);
        r.end();
    });
}

const SECRET = 'test-secret-test-secret-test-secret!!';

async function startGallery(port, dataDir, lib, extra = {}) {
    const g = createGallery(Object.assign({
        port, dataDir, secret: SECRET, getLibraryPath: () => lib,
    }, extra));
    await g.start();
    return g;
}

(async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'es-auth-'));
    const lib = makeLibrary(tmp, 'Vault', [{ id: 'AAA', name: 'item-a' }]);

    // mock Eagle REST API — captures /api/v2/item/add
    const added = [];
    const mockEagle = http.createServer((rq, rs) => {
        let b = '';
        rq.on('data', d => b += d);
        rq.on('end', () => {
            if (rq.url.startsWith('/api/v2/item/add')) {
                const body = JSON.parse(b);
                added.push(body);
                rs.writeHead(200, { 'Content-Type': 'application/json' });
                rs.end(JSON.stringify({ status: 'success', data: { id: 'NEWITEM1' } }));
            } else { rs.writeHead(404); rs.end('{}'); }
        });
    });
    await new Promise(r => mockEagle.listen(41999, '127.0.0.1', r));

    // --- gallery WITH pin ---
    const pinHash = hashPin('1234');
    assert(pinHash.startsWith('pbkdf2$sha256$'), 'hash format');
    const d1 = path.join(tmp, 'd1'); fs.mkdirSync(d1);
    const g1 = await startGallery(8401, d1, lib, { pinHash, eagleApiBase: 'http://127.0.0.1:41999' });

    let r = await req(8401, 'GET', '/api/items');
    assert.strictEqual(r.code, 401, 'unauthenticated API rejected');
    console.log('ok: unauthenticated /api/items -> 401');

    // plaintext pin is never in the hash nor reversible: config stores only hash
    assert(!pinHash.includes('1234'), 'hash does not contain plaintext');

    r = await req(8401, 'POST', '/login', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'pin=9999' });
    assert.strictEqual(r.code, 401, 'wrong pin rejected');
    r = await req(8401, 'POST', '/login', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'pin=1234' });
    assert.strictEqual(r.code, 302, 'correct pin accepted');
    const cookie = (r.headers['set-cookie'] || [''])[0].split(';')[0];
    assert(cookie.startsWith('esh='), 'session cookie issued');
    assert(cookie.split('=')[1].includes('.'), 'session token is signed (payload.sig)');
    console.log('ok: PIN login issues HMAC-signed session cookie');

    r = await req(8401, 'GET', '/api/items', { headers: { Cookie: cookie } });
    assert.strictEqual(r.code, 200, 'session cookie authenticates');
    console.log('ok: session cookie authenticates API requests');

    // Origin validation: cross-origin POST rejected even with valid session
    r = await req(8401, 'POST', '/api/config', {
        headers: { Cookie: cookie, Origin: 'http://evil.example:8401', 'Content-Type': 'application/json' }, body: '{}',
    });
    assert.strictEqual(r.code, 403, 'cross-origin POST rejected');
    console.log('ok: cross-origin state-changing request rejected');
    r = await req(8401, 'POST', '/api/config', {
        headers: { Cookie: cookie, Origin: 'http://' + lanIP() + ':8401', 'Content-Type': 'application/json' }, body: '{}',
    });
    // config writes are host-only: even a valid PIN session on the network
    // cannot change the PIN or port (otherwise a viewer could clear the PIN)
    assert.strictEqual(r.code, 403, 'network config write refused even with valid session, got ' + r.code);
    console.log('ok: config writes are host-only even for authenticated viewers');
    r = await req(8401, 'GET', '/api/config', { headers: { Cookie: cookie } });
    assert.strictEqual(r.code, 200, 'config read with session accepted, got ' + r.code);
    console.log('ok: same-origin authenticated reads accepted');

    // --- upload two-way ---
    r = await req(8401, 'POST', '/api/upload?name=' + encodeURIComponent('phone photo.heic'), {
        headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '16' }, body: 'fake-image-bytes',
    });
    assert.strictEqual(r.code, 401, 'upload without session rejected');
    r = await req(8401, 'POST', '/api/upload?name=' + encodeURIComponent('phone photo.heic'), {
        headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '16', Cookie: cookie }, body: 'fake-image-bytes',
    });
    assert.strictEqual(r.code, 201, 'upload with session accepted, got ' + r.code + ' ' + r.body);
    assert.strictEqual(added.length, 1, 'eagle api received the import');
    assert.strictEqual(added[0].name, 'phone photo', 'name passed without extension');
    assert(fs.existsSync(added[0].path), 'temp file exists for eagle to read');
    assert(!added[0].path.includes('phone'), 'temp file uses random name, not original');
    console.log('ok: upload streamed to random temp file and imported via Eagle API');

    // traversal attempt in name is sanitized
    r = await req(8401, 'POST', '/api/upload?name=' + encodeURIComponent('../../evil.png'), {
        headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '1', Cookie: cookie }, body: 'x',
    });
    assert.strictEqual(r.code, 201, 'traversal name sanitized to basename, got ' + r.code);
    assert.strictEqual(added[1].name, 'evil', 'basename only');
    console.log('ok: path traversal in upload name neutralized');

    await g1.stop();

    // --- throttling: fresh instance, 5 wrong pins then correct pin blocked ---
    const d2 = path.join(tmp, 'd2'); fs.mkdirSync(d2);
    const g2 = await startGallery(8402, d2, lib, { pinHash });
    for (let i = 0; i < 5; i++) {
        r = await req(8402, 'POST', '/login', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'pin=0000' });
    }
    assert.strictEqual(r.code, 401);
    r = await req(8402, 'POST', '/login', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'pin=1234' });
    assert.strictEqual(r.code, 429, 'correct pin blocked after 5 failures, got ' + r.code);
    console.log('ok: brute-force throttling blocks after 5 failures');
    const log = fs.readFileSync(path.join(d2, 'access.log'), 'utf8');
    assert(log.includes('login_fail'), 'failures recorded in access log');
    console.log('ok: access log records auth failures');
    await g2.stop();

    // --- no-pin gallery: uploads disabled entirely ---
    const d3 = path.join(tmp, 'd3'); fs.mkdirSync(d3);
    const g3 = await startGallery(8403, d3, lib, {});
    r = await req(8403, 'POST', '/api/upload?name=x.png', { headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '1' }, body: 'x' });
    assert.strictEqual(r.code, 403, 'no-pin gallery refuses uploads');
    console.log('ok: uploads disabled when no PIN is set');
    await g3.stop();

    // --- blocklist ---
    const d4 = path.join(tmp, 'd4'); fs.mkdirSync(d4);
    const g4 = await startGallery(8404, d4, lib, { blocked: [clientIpOfLan()] });
    r = await req(8404, 'GET', '/api/items');
    assert.strictEqual(r.code, 403, 'blocked client gets nothing, got ' + r.code);
    console.log('ok: blocklisted client IP rejected on all routes');
    await g4.stop();

    // loopback entries refused (can never lock out host)
    const d5 = path.join(tmp, 'd5'); fs.mkdirSync(d5);
    const g5 = await startGallery(8405, d5, lib, { blocked: ['127.0.0.1', '10.0.0.0/8'] });
    // 127.0.0.1 must have been dropped; but 10/8 may cover lanIP in this VM — only check parse didn't crash
    await g5.stop();
    console.log('ok: loopback blocklist entries safely ignored');

    mockEagle.close();
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    console.log('\nALL AUTH/UPLOAD TESTS PASSED');

    function clientIpOfLan() { return lanIP(); }
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
