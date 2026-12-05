'use strict';
const fs = require('fs'), path = require('path'), os = require('os'), http = require('http'), assert = require('assert');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'es-ctrl-'));
process.chdir(tmp);
require('../js/service.js');

function req(p, method, headers, body) {
  return new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: 8320, path: p, method, headers }, res => {
      let b=''; res.on('data',d=>b+=d); res.on('end',()=>resolve({code:res.statusCode,body:b}));
    });
    r.on('error', e => resolve({code:0, body:String(e)}));
    if (body) r.write(body);
    r.end();
  });
}

setTimeout(async () => {
  try {
    // token file exists, unpredictable
    const tok = fs.readFileSync(path.join(tmp,'.ctrl-token'),'utf8').trim();
    assert(tok.length >= 32, 'token generated');
    assert(!fs.existsSync(path.join(tmp,'config.json')) || !(fs.readFileSync(path.join(tmp,'config.json'),'utf8').includes(tok)), 'token not in config.json');
    console.log('ok: unpredictable token generated in .ctrl-token, absent from config.json');

    // no headers -> 403
    let r = await req('/control/status','GET',{});
    assert.strictEqual(r.code, 403, 'no headers rejected, got '+r.code);
    // fixed header only (the old exploit) -> 403
    r = await req('/control/start','POST',{'X-ES-Ctrl':'1','Host':'127.0.0.1:8320'},'{}');
    assert.strictEqual(r.code, 403, 'fixed-header-only rejected (old attack dead), got '+r.code);
    console.log('ok: fixed-header-only request (old exploit) rejected');
    // correct token but attacker Host (DNS rebinding) -> 403
    r = await req('/control/start','POST',{'X-ES-Ctrl':'1','X-ES-Ctrl-Token':tok,'Host':'attacker.com:8320'},'{}');
    assert.strictEqual(r.code, 403, 'rebinding host rejected, got '+r.code);
    // correct token, attacker Origin -> 403
    r = await req('/control/start','POST',{'X-ES-Ctrl':'1','X-ES-Ctrl-Token':tok,'Host':'127.0.0.1:8320','Origin':'https://evil.example'},'{}');
    assert.strictEqual(r.code, 403, 'foreign origin rejected, got '+r.code);
    console.log('ok: attacker Host and Origin rejected even with valid token');
    // wrong token -> 403
    r = await req('/control/status','GET',{'X-ES-Ctrl':'1','X-ES-Ctrl-Token':'0'.repeat(48),'Host':'127.0.0.1:8320'});
    assert.strictEqual(r.code, 403, 'wrong token rejected');
    // full correct request -> 200
    r = await req('/control/status','GET',{'X-ES-Ctrl':'1','X-ES-Ctrl-Token':tok,'Host':'127.0.0.1:8320'});
    assert.strictEqual(r.code, 200, 'panel-shaped request accepted, got '+r.code);
    assert(JSON.parse(r.body).enabled === false);
    console.log('ok: panel-shaped request with token + loopback Host accepted');
    console.log('\nALL CONTROL-PLANE AUTH TESTS PASSED');
    process.exit(0);
  } catch (e) { console.error('FAIL:', e.message); process.exit(1); }
}, 800);
