// Calculs et faux serveurs du CTF. Aucune dépendance au navigateur.
const enc = s => new TextEncoder().encode(s), dec = b => new TextDecoder().decode(Uint8Array.from(b));
const toHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
function fromHex(s) { s = s.replace(/0x|[^\da-f]/gi, ""); if (!s || s.length % 2) throw Error("Il faut un nombre pair de chiffres hexadécimaux."); return Uint8Array.from(s.match(/../g), x => parseInt(x, 16)); }
function sha256(s) {
  const K = [], h = [], P = []; for (let n = 2; P.length < 64; n++) if (P.every(p => n % p)) { P.push(n); const f = x => (x - Math.floor(x)) * 4294967296 | 0; if (h.length < 8) h.push(f(Math.sqrt(n))); K.push(f(Math.cbrt(n))); }
  const m = enc(s), L = (m.length + 72 >> 6) << 6, b = new Uint8Array(L); b.set(m); b[m.length] = 128; const v = new DataView(b.buffer); v.setUint32(L - 4, m.length * 8); const r = (x, n) => x >>> n | x << 32 - n;
  for (let i = 0; i < L; i += 64) { const w = []; for (let j = 0; j < 64; j++) w[j] = j < 16 ? v.getInt32(i + j * 4) : w[j - 16] + (r(w[j - 15], 7) ^ r(w[j - 15], 18) ^ w[j - 15] >>> 3) + w[j - 7] + (r(w[j - 2], 17) ^ r(w[j - 2], 19) ^ w[j - 2] >>> 10) | 0; let [a, B, c, d, e, f, g, H] = h; for (let j = 0; j < 64; j++) { const t = H + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + (e & f ^ ~e & g) + K[j] + w[j] | 0, u = (r(a, 2) ^ r(a, 13) ^ r(a, 22)) + (a & B ^ a & c ^ B & c) | 0; H = g; g = f; f = e; e = d + t | 0; d = c; c = B; B = a; a = t + u | 0; } [a, B, c, d, e, f, g, H].forEach((x, k) => h[k] = h[k] + x | 0); }
  return h.map(x => (x >>> 0).toString(16).padStart(8, "0")).join("");
}
const caesar = (s, k) => s.replace(/[a-z]/gi, c => { const b = c < "a" ? 65 : 97; return String.fromCharCode(((c.charCodeAt(0) - b + k) % 26 + 26) % 26 + b); });
function vigenere(s, key, dir = -1) { const k = key.toLowerCase().replace(/[^a-z]/g, ""); if (!k) throw Error("Il faut une clé en lettres."); let i = 0; return s.replace(/[a-z]/gi, c => caesar(c, dir * (k.charCodeAt(i++ % k.length) - 97))); }
const xor = (b, k) => b.map((x, i) => x ^ k[i % k.length]);
function powmod(b, e, n) { b = BigInt(b) % BigInt(n); e = BigInt(e); n = BigInt(n); let r = 1n; while (e > 0n) { if (e & 1n) r = r * b % n; b = b * b % n; e >>= 1n; } return r; }
function inverse(a, m) { let [r, s, x, y] = [BigInt(a), BigInt(m), 1n, 0n]; while (s) { const q = r / s;[r, s] = [s, r - q * s];[x, y] = [y, x - q * y]; } if (r !== 1n) throw Error("Pas d'inverse : ces nombres ont un diviseur commun."); return (x % BigInt(m) + BigInt(m)) % BigInt(m); }
function factor(n) { n = Number(n); if (!Number.isSafeInteger(n) || n < 2 || n > 1e13) throw Error("Donne un entier entre 2 et 10 000 milliards."); const o = []; for (let p = 2; p * p <= n; p++) while (n % p === 0) { o.push(p); n /= p; } if (n > 1) o.push(n); return o; }
const b64d = s => { try { return dec(Uint8Array.from(atob(s.replace(/\s|%3D/gi, m => m[0] === "%" ? "=" : "")), c => c.charCodeAt(0))); } catch { throw Error("Ce n'est pas du Base64 valide."); } }, b64e = s => btoa(String.fromCharCode(...enc(s)));
const ints = s => { const a = s.match(/\d+/g); if (!a) throw Error("Il faut au moins un nombre."); return a; };
// Faux serveurs. Une page statique ne peut pas cacher un secret : il est seulement brouillé.
const hide = h => dec(xor(fromHex(h), enc("pas de triche")));
// Petit évaluateur SQL : WHERE avec =, AND, OR, chaînes, nombres et commentaires.
function sqlLogin(user, pass, rows) {
  const q = `SELECT login, note FROM comptes WHERE login = '${user}' AND passe = '${pass}'`, T = [], re = /\s+|--.*|#.*|'((?:[^']|'')*)'|(\d+)|(<>|!=|=|\(|\))|([a-z_]+)|(.)/giy; const w = q.slice(q.indexOf("WHERE") + 5); let m; re.lastIndex = 0;
  const bad = t => ({ q, error: `Erreur SQL près de ${t}` });
  while (re.lastIndex < w.length && (m = re.exec(w))) { if (m[1] !== undefined) T.push({ v: m[1].replace(/''/g, "'") }); else if (m[2]) T.push({ v: +m[2] }); else if (m[3]) T.push({ o: m[3] }); else if (m[4]) { const u = m[4].toLowerCase(); T.push(["and", "or", "not"].includes(u) ? { o: u } : { c: u }); } else if (m[5]) return bad(m[5]); }
  let p; const E = (r) => { let a = N(r); while (T[p]?.o === "or") { p++; const b = N(r); a = a || b; } return a; }, N = r => { let a = P(r); while (T[p]?.o === "and") { p++; const b = P(r); a = a && b; } return a; }, V = r => { const t = T[p++]; if (!t || t.o) throw t?.o || "la fin"; if (t.c) { if (t.c === "true") return 1; if (t.c === "false") return 0; if (!(t.c in r)) throw t.c; return r[t.c]; } return t.v; }, P = r => { if (T[p]?.o === "not") { p++; return !P(r); } if (T[p]?.o === "(") { p++; const a = E(r); if (T[p++]?.o !== ")") throw ")"; return a; } const a = V(r), o = T[p]?.o; if (o === "=" || o === "<>" || o === "!=") { p++; const b = V(r); return (String(a) === String(b)) === (o === "="); } return typeof a === "number" ? !!a : false; };
  try { const out = rows.filter(r => { p = 0; const a = E(r); if (p < T.length) throw T[p].o || T[p].c || T[p].v; return a; }); return { q, rows: out }; } catch (e) { return bad(e); }
}
function cookiePage(c, secret) { const v = c.match(/session=([^;\s]+)/)?.[1] ?? c.trim(); let o; try { o = JSON.parse(b64d(v)); } catch { return "400 : session illisible."; } if (!o || typeof o !== "object") return "400 : session illisible."; return o.role === "admin" ? `Bonjour ${String(o.user)}. Note interne : ${hide(secret)}` : `Bonjour ${String(o.user)}. Ton rôle « ${String(o.role)} » ne donne pas accès aux notes internes.`; }
