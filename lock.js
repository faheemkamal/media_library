'use strict';
/* Opens the encrypted library in the browser. Must match Vault.cs.
   password -> PBKDF2-SHA256 -> master -> separate keys for encrypting, authenticating and naming (HMAC-SHA256)
   file     =  16-byte IV | AES-256-CBC ciphertext | HMAC-SHA256 over (path, 0, IV, ciphertext)
   plaintext = 4-byte length | data | zero padding, so file sizes give little away                                */
{
const $ = id => document.getElementById(id), text = new TextEncoder(), LOCK = window.LOCK;
const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const HMAC = {name: 'HMAC', hash: 'SHA-256'};
let keys = null;

async function derive(password) {
  const base = await crypto.subtle.importKey('raw', text.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt: bytes(LOCK.salt), iterations: LOCK.rounds}, base, 256);
  const root = await crypto.subtle.importKey('raw', master, HMAC, false, ['sign']), sub = l => crypto.subtle.sign('HMAC', root, text.encode(l));
  return {salt: LOCK.salt, enc: await crypto.subtle.importKey('raw', await sub('encrypt'), 'AES-CBC', false, ['decrypt']),
    mac: await crypto.subtle.importKey('raw', await sub('authenticate'), HMAC, false, ['verify']), name: await crypto.subtle.importKey('raw', await sub('name'), HMAC, false, ['sign'])};
}
async function unseal(k, path) {
  const name = hex((await crypto.subtle.sign('HMAC', k.name, text.encode(path))).slice(0, 16));
  let r; try { r = await fetch(`v/${name}.bin`); } catch { throw Error('offline'); }
  if (r.status === 404) throw Error('password'); if (!r.ok) throw Error('offline');
  const all = new Uint8Array(await r.arrayBuffer()), body = all.subarray(0, -32), head = text.encode(path + '\0'), signed = new Uint8Array(head.length + body.length);
  signed.set(head); signed.set(body, head.length);
  if (!await crypto.subtle.verify('HMAC', k.mac, all.subarray(-32), signed)) throw Error('damaged');
  const plain = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-CBC', iv: body.subarray(0, 16)}, k.enc, body.subarray(16)));
  return plain.subarray(4, 4 + new DataView(plain.buffer).getUint32(0));
}

/* keys can be remembered on this device; they are stored as non-exportable key objects, never as the password */
const store = (mode, fn) => new Promise((ok, no) => { const o = indexedDB.open('media-library', 1); o.onupgradeneeded = () => o.result.createObjectStore('keys'); o.onerror = () => no(o.error);
  o.onsuccess = () => { const t = o.result.transaction('keys', mode), q = fn(t.objectStore('keys')); t.oncomplete = () => { ok(q.result); o.result.close(); }; t.onerror = () => no(t.error); }; });

/* pictures: decrypt when they come near the screen, keep recent ones ready */
const ready = new Map(), LIMIT = 500;
const near = new IntersectionObserver(list => { for (const e of list) if (e.isIntersecting) { near.unobserve(e.target); show(e.target); } }, {rootMargin: '500px 900px'});
async function show(img) {
  const path = img.dataset.enc; let job = ready.get(path);
  if (!job) { job = unseal(keys, path).then(b => URL.createObjectURL(new Blob([b], {type: 'image/jpeg'}))); ready.set(path, job); trim(); }
  try { const url = await job; ready.set(path, url); img.src = url; } catch { ready.delete(path); }
}
function trim() { for (const [path, url] of ready) { if (ready.size <= LIMIT) return; if (typeof url === 'string' && !document.querySelector(`img[data-enc="${path}"]`)) { URL.revokeObjectURL(url); ready.delete(path); } } }
const watch = img => { const url = ready.get(img.dataset.enc); if (typeof url === 'string') img.src = url; else near.observe(img); };
const seen = new MutationObserver(list => { for (const m of list) for (const n of m.addedNodes) if (n.nodeType === 1) { if (n.matches('[data-enc]')) watch(n); n.querySelectorAll('[data-enc]').forEach(watch); } });

async function enter(k) {
  const packed = await unseal(k, 'bundle'); keys = k; window.LOCKED = true;
  const b = await new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream('gzip'))).json();
  const css = document.createElement('style'); css.textContent = b.css; $('lockcss').replaceWith(css);
  seen.observe(document.body, {childList: true, subtree: true}); document.body.innerHTML = b.html;
  for (const code of [b.data, b.js]) { const s = document.createElement('script'); s.textContent = code; document.body.append(s); }
  const out = document.createElement('button'); out.type = 'button'; out.className = 'btn'; out.style.marginTop = '20px'; out.textContent = 'Lock this device';
  out.onclick = async () => { try { await store('readwrite', s => s.clear()); } catch {} location.reload(); };
  document.querySelector('.foot').append(out);
}
const WHY = {password: 'That password didn\u2019t work.', offline: 'Couldn\u2019t reach the site. Check your connection and try again.', damaged: 'Part of the site looks damaged. Try again in a minute.'};
const say = (m, busy) => { $('msg').textContent = m; $('msg').className = busy ? 'busy' : ''; };

$('gate').addEventListener('submit', async e => {
  e.preventDefault(); $('go').disabled = true; say('Unlocking\u2026', true);
  const keep = $('keep').checked;
  try { const k = await derive($('pw').value); await enter(k); if (keep) store('readwrite', s => s.put(k, 'k')).catch(() => {}); }
  catch (x) { if (!$('go')) throw x; say(WHY[x.message] || 'Something went wrong while unlocking. Try a current version of Chrome, Edge, Firefox or Safari.'); $('go').disabled = false; $('pw').select(); }
});
(async () => {
  if (!window.crypto?.subtle || !window.DecompressionStream) { say('This browser is too old to unlock the library. Try a current version of Chrome, Edge, Firefox or Safari.'); $('go').disabled = true; return; }
  let k; try { k = await store('readonly', s => s.get('k')); } catch {}
  if (!k || k.salt !== LOCK.salt) return;
  $('go').disabled = true; say('Opening\u2026', true);
  try { await enter(k); } catch (x) { if (!$('go')) throw x; $('go').disabled = false; if (x.message === 'password') { store('readwrite', s => s.clear()).catch(() => {}); say(''); } else say(WHY[x.message] || ''); }
})();
}
