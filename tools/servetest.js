'use strict';
// Serving-layer tests: Range requests, HEAD, cache/CSP headers, RFC 5987
// download names, noise-file filtering in the scanner.
const fs = require('fs'), path = require('path'), os = require('os'), http = require('http');
const { createGallery, lanIP } = require('../server/server.js');

(async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-serve-'));
    const lib = path.join(tmp, 'T.library');
    const info = path.join(lib, 'images', 'ABC123.info');
    fs.mkdirSync(info, { recursive: true });
    fs.writeFileSync(path.join(info, 'video.mp4'), Buffer.alloc(100000, 7));
    fs.writeFileSync(path.join(info, 'metadata.json'), JSON.stringify({ id: 'ABC123', name: 'v', ext: 'mp4' }));
    fs.writeFileSync(path.join(info, '.DS_Store'), 'noise');
    fs.writeFileSync(path.join(info, 'Thumbs.db'), 'noise');
    fs.writeFileSync(path.join(lib, 'mtime.json'), '{}');
    fs.writeFileSync(path.join(lib, 'metadata.json'), JSON.stringify({ folders: [] }));

    const g = createGallery({ libraryPath: lib, port: 8899, dataDir: tmp, pinHash: '' });
    await g.start();
    for (let i = 0; i < 50 && g.status().total === 0; i++) await new Promise(r => setTimeout(r, 100));
    if (g.status().total === 0) { console.error('scan never populated'); process.exit(1); }
    const host = lanIP();

    const get = (p, headers, method) => new Promise((res, rej) => {
        const rq = http.request({ host, port: 8899, path: p, headers: headers || {}, method: method || 'GET' }, rr => {
            const chunks = [];
            rr.on('data', c => chunks.push(c));
            rr.on('end', () => res({ status: rr.statusCode, headers: rr.headers, len: Buffer.concat(chunks).length }));
        });
        rq.on('error', rej); rq.end();
    });

    let pass = true;
    const t = (name, cond) => { console.log((cond ? 'ok: ' : 'FAIL: ') + name); if (!cond) pass = false; };

    const full = await get('/img/ABC123');
    t('asset served is video.mp4, not noise files', full.status === 200 && full.len === 100000);
    t('accept-ranges bytes', full.headers['accept-ranges'] === 'bytes');
    t('media is cacheable', /max-age/.test(full.headers['cache-control'] || ''));
    const part = await get('/img/ABC123', { range: 'bytes=100-199' });
    t('range 100-199 -> 206, 100 bytes, correct content-range',
        part.status === 206 && part.len === 100 && part.headers['content-range'] === 'bytes 100-199/100000');
    const suffix = await get('/img/ABC123', { range: 'bytes=-50' });
    t('suffix range -50 -> 50 bytes', suffix.status === 206 && suffix.len === 50);
    const open = await get('/img/ABC123', { range: 'bytes=500-' });
    t('open range 500- -> rest of file', open.status === 206 && open.len === 99500);
    const bad = await get('/img/ABC123', { range: 'bytes=99999999-' });
    t('out-of-range -> 416', bad.status === 416);
    const head = await get('/img/ABC123', {}, 'HEAD');
    t('HEAD -> headers only, correct length', head.len === 0 && String(head.headers['content-length']) === '100000');
    const dl = await get('/dl/ABC123');
    t('rfc5987 content-disposition', /filename\*=UTF-8''/.test(dl.headers['content-disposition'] || ''));
    const html = await get('/');
    t('gallery html has frame-ancestors none', /frame-ancestors 'none'/.test(html.headers['content-security-policy'] || ''));
    t('gallery html is no-store', html.headers['cache-control'] === 'no-store');

    await g.stop();
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    console.log(pass ? '\nALL SERVING TESTS PASSED' : '\nSOME TESTS FAILED');
    process.exit(pass ? 0 : 1);
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
