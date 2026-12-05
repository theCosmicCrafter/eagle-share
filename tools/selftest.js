// Functional selftest for LAN Gallery security fixes.
// 1. cache isolation: a cache written for library A must never serve for library B
// 2. stale data must not be served while the correct index is prepared
// Run: node tools/selftest.js
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const assert = require('assert');
const { createGallery, lanIP } = require('../server/server.js');

function makeLibrary(root, name, items) {
    const lib = path.join(root, name + '.library');
    fs.mkdirSync(path.join(lib, 'images'), { recursive: true });
    fs.writeFileSync(path.join(lib, 'metadata.json'), JSON.stringify({ folders: [] }));
    fs.writeFileSync(path.join(lib, 'mtime.json'), '{}');
    for (const it of items) {
        const d = path.join(lib, 'images', it.id + '.info');
        fs.mkdirSync(d, { recursive: true });
        fs.writeFileSync(path.join(d, 'metadata.json'), JSON.stringify({
            id: it.id, name: it.name, ext: 'png', tags: it.tags || [],
            annotation: it.annotation || '', modificationTime: 1,
        }));
        fs.writeFileSync(path.join(d, it.name + '.png'), 'x');
    }
    return lib;
}

function get(port, p, host) {
    return new Promise((resolve, reject) => {
        const req = http.get({ host: lanIP(), port, path: p, headers: host ? { Host: host } : {} }, res => {
            let b = '';
            res.on('data', d => b += d);
            res.on('end', () => resolve({ code: res.statusCode, body: b }));
        });
        req.on('error', reject);
    });
}

(async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'es-test-'));
    const dataDir = path.join(tmp, 'data');
    fs.mkdirSync(dataDir);
    const libA = makeLibrary(tmp, 'Alpha', [{ id: 'AAA', name: 'secret-alpha', tags: ['alpha-tag'], annotation: 'alpha-note' }]);
    const libB = makeLibrary(tmp, 'Beta', [{ id: 'BBB', name: 'beta-item', tags: ['beta-tag'] }]);

    // --- scan library A, producing A's cache ---
    let cur = libA;
    const g = createGallery({ port: 8391, dataDir, getLibraryPath: () => cur });
    await g.rescan.__proto__; // noop
    g.cfg; // noop
    // start against A
    const r1 = await g.start();
    assert(r1.url, 'started');
    // wait for scan to finish writing cache
    await new Promise(r => setTimeout(r, 1500));
    let res = await get(8391, '/api/items');
    assert(res.body.includes('secret-alpha'), 'serves A items');
    const caches = fs.readdirSync(dataDir).filter(f => f.startsWith('index_cache'));
    assert.strictEqual(caches.length, 1, 'one cache file for A, got: ' + caches.join(','));
    console.log('ok: library A served, cache written as', caches[0]);

    await g.stop();

    // --- switch to library B: stale A data must never appear ---
    cur = libB;
    const r2 = await g.start();
    assert(!r2.cached, 'no valid cache for B on first start');
    // immediately after start (scan in flight), items must be empty — not A's data
    res = await get(8391, '/api/items');
    assert(!res.body.includes('secret-alpha'), 'STALE LEAK: A items visible after switch!');
    assert(!res.body.includes('alpha-note'), 'STALE LEAK: A annotation visible after switch!');
    console.log('ok: no stale library-A data served after switching to B');
    await new Promise(r => setTimeout(r, 1500));
    res = await get(8391, '/api/items');
    assert(res.body.includes('beta-item'), 'serves B items after scan');
    assert(!res.body.includes('secret-alpha'), 'no cross-contamination after scan');
    const caches2 = fs.readdirSync(dataDir).filter(f => f.startsWith('index_cache'));
    assert.strictEqual(caches2.length, 1, 'foreign cache pruned, got: ' + caches2.join(','));
    console.log('ok: foreign cache pruned; only', caches2[0], 'remains');

    // --- foreign Host rejection on the gallery server ---
    res = await get(8391, '/api/items', 'evil.example.com:8391');
    assert.strictEqual(res.code, 421, 'foreign Host rejected, got ' + res.code);
    console.log('ok: foreign Host rejected with 421');

    await g.stop();

    // --- tampered cache must be rejected ---
    const cacheFile = path.join(dataDir, caches2[0]);
    const c = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    c.libraryId = 'deadbeefdeadbeefdeadbeef';
    fs.writeFileSync(cacheFile, JSON.stringify(c));
    await g.start();
    res = await get(8391, '/api/items');
    assert(!res.body.includes('beta-item'), 'tampered cache must not be served');
    console.log('ok: tampered cache (wrong libraryId) is not served');
    await g.stop();

    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    console.log('\nALL CACHE-ISOLATION TESTS PASSED');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
