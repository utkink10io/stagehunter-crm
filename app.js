// Copie mobile en lecture seule de Stage Hunter.
// La clé de déchiffrement arrive une seule fois par le lien du QR code (#k=…) : la partie après « # » d'une adresse
// n'est jamais envoyée au serveur. Sur le téléphone, elle n'est gardée que chiffrée par un code PIN
// (PBKDF2-SHA256, 600 000 itérations, puis AES-GCM). 5 codes faux d'affilée effacent la clé : il faut rescanner.
// La clé déverrouillée ne reste qu'en mémoire ; l'appli se reverrouille après 5 minutes en arrière-plan.
'use strict';
const STORE = 'stagehunter-key-v2';
const LEGACY = 'stagehunter-key';
const TRIES = 'stagehunter-tries';
const MAX_TRIES = 5;
const ITER = 600000;
const LOCK_AFTER_MS = 5 * 60 * 1000;
let DATA = null;
let KEY = null;
let hiddenAt = 0;
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const b64urlDecode = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function pinKey(pin, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function storeWrapped(rawKey, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await pinKey(pin, salt), rawKey));
  localStorage.setItem(STORE, JSON.stringify({ salt: b64(salt), iv: b64(iv), ct: b64(ct) }));
  localStorage.removeItem(LEGACY);
  localStorage.setItem(TRIES, '0');
}
async function unwrap(pin) {
  const w = JSON.parse(localStorage.getItem(STORE));
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(w.iv) }, await pinKey(pin, unb64(w.salt)), unb64(w.ct));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
}
function forget() {
  [STORE, LEGACY, TRIES].forEach((k) => localStorage.removeItem(k));
  KEY = null; DATA = null;
}

async function fetchBlob() {
  const r = await fetch('data.bin?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('copie introuvable');
  return new Uint8Array(await r.arrayBuffer());
}
async function openBlob(blob, key) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(3, 15) }, key, blob.slice(15));
  const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'));
  return JSON.parse(await new Response(stream).text());
}

function lockScreen(text, mode) {
  $('app').hidden = true; $('lock').hidden = false;
  $('page').innerHTML = ''; $('nav').innerHTML = '';
  $('msg').textContent = text;
  const f = $('pinform');
  f.hidden = !mode; f.dataset.mode = mode || '';
  $('pin').value = ''; $('pin2').value = '';
  $('pin').placeholder = mode === 'create' ? 'Nouveau code' : 'Code PIN';
  $('pin2').hidden = mode !== 'create'; $('pin2').required = mode === 'create';
  $('pinbtn').textContent = mode === 'create' ? 'Enregistrer le code' : 'Déverrouiller';
  if (mode) $('pin').focus();
}
function show() {
  $('lock').hidden = true; $('app').hidden = false;
  $('nav').innerHTML = DATA.nav;
  $('when').textContent = 'Copie du ' + DATA.generated_at + ' · lecture seule';
  route();
}
function route() {
  const path = decodeURIComponent(location.hash.slice(1) || '/').split('#')[0];
  $('page').innerHTML = DATA.pages[path] || '<div class="panel"><h2>Page non disponible</h2><p class="muted">Cette vue n\'existe que dans le CRM de ton ordinateur.</p></div>';
  document.querySelectorAll('#nav a').forEach((a) => {
    const h = a.getAttribute('href');
    a.classList.toggle('on', h === path || (h === '/candidatures' && path.startsWith('/candidature/')));
  });
  window.scrollTo(0, 0);
}
async function refresh() {
  try { DATA = await openBlob(await fetchBlob(), KEY); show(); }
  catch (e) {
    if (e.name === 'OperationError') { forget(); lockScreen('La clé de ce téléphone ne correspond plus : rescanne le QR code.'); }
    else if (!DATA) lockScreen('Impossible de charger la copie (' + e.message + '). Vérifie ta connexion.');
  }
}

let pendingRaw = null; // clé reçue par le QR code, en attente du choix du code PIN
$('pinform').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pin = $('pin').value;
  if ($('pinform').dataset.mode === 'create') {
    if (pin !== $('pin2').value) { lockScreen('Les deux codes sont différents. Recommence.', 'create'); return; }
    $('msg').textContent = 'Enregistrement…';
    await storeWrapped(pendingRaw, pin);
    pendingRaw = null;
    KEY = await unwrap(pin);
    await refresh();
    return;
  }
  $('msg').textContent = 'Vérification…';
  try {
    KEY = await unwrap(pin);
    localStorage.setItem(TRIES, '0');
    await refresh();
  } catch (err) {
    const n = Number(localStorage.getItem(TRIES) || 0) + 1;
    if (n >= MAX_TRIES) { forget(); lockScreen('Trop de codes faux : l\'accès a été effacé de ce téléphone. Rescanne le QR code.'); return; }
    localStorage.setItem(TRIES, String(n));
    lockScreen('Code faux. Encore ' + (MAX_TRIES - n) + ' essai(s) avant effacement.', 'unlock');
  }
});

// PDF du dossier de candidature : contenu dans la copie chiffrée, ouvert sans rien redemander au serveur.
function openFile(path) {
  const f = DATA && DATA.files && DATA.files[path];
  if (!f) return false;
  const blob = new Blob([Uint8Array.from(atob(f.b64), (c) => c.charCodeAt(0))], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = f.name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  return true;
}
document.addEventListener('click', (e) => {
  const a = e.target.closest('a[href^="/"]');
  if (!a) return;
  e.preventDefault();
  if (openFile(a.getAttribute('href'))) return;
  location.hash = a.getAttribute('href');
});
window.addEventListener('hashchange', () => DATA && route());
$('out').addEventListener('click', () => {
  if (!confirm('Retirer l\'accès de ce téléphone ? Il faudra rescanner le QR code.')) return;
  forget(); location.hash = ''; location.reload();
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (!KEY) return;
  if (Date.now() - hiddenAt > LOCK_AFTER_MS) { KEY = null; DATA = null; lockScreen('Appli verrouillée.', 'unlock'); return; }
  refresh();
});

(async () => {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js');
  const m = location.hash.match(/^#k=([A-Za-z0-9_-]{43})$/);
  if (m) { pendingRaw = b64urlDecode(m[1]); history.replaceState(null, '', location.pathname); }
  else if (localStorage.getItem(LEGACY)) { pendingRaw = b64urlDecode(localStorage.getItem(LEGACY)); }
  if (pendingRaw) { lockScreen('Choisis un code PIN de 6 chiffres ou plus : il protège l\'accès sur ce téléphone.', 'create'); return; }
  if (localStorage.getItem(STORE)) { lockScreen('Entre ton code PIN.', 'unlock'); return; }
  lockScreen('Ce téléphone n\'a pas encore accès. Scanne le QR code « Accès mobile » affiché sur ton ordinateur.');
})();
