#!/usr/bin/env python3
"""Arma el sitio cifrado cosecha.fincaelalba.cr.

La plantilla y los datos fijos de la temporada 2025-26 viven cifrados en paquete.enc.
Cada noche se agregan las filas de Odoo (cosecha y días), se arma la página y se cifra
con la frase de acceso. Sin la frase, el repositorio público no muestra ningún dato.

Uso:
  python3 construir.py empaquetar --plantilla plantilla.html --base base.json --repo DIR
  python3 construir.py construir --repo DIR --cosecha cosecha.json --dias dias.json [--actualizado "26 nov 2026, 7:50 p. m."]
La frase se lee de la variable de entorno FRASE_COSECHA.
"""
import argparse, base64, json, os, secrets, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600_000
MES = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic']


def llave(frase, sal):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sal, iterations=ITER).derive(frase.encode('utf-8'))


def cifrar(k, datos):
    iv = secrets.token_bytes(12)
    return iv, AESGCM(k).encrypt(iv, datos, None)


def sal_de(repo):
    p = os.path.join(repo, 'sal.txt')
    if not os.path.exists(p):
        with open(p, 'w') as f:
            f.write(secrets.token_hex(16))
    return bytes.fromhex(open(p).read().strip())


def frase():
    f = ' '.join(os.environ.get('FRASE_COSECHA', '').strip().lower().split())
    if len(f) < 8:
        sys.exit('Falta FRASE_COSECHA (mínimo 8 caracteres).')
    return f


def filas(path):
    """Acepta la lista de documentos de db_list ({id, data, ...}) o una lista de filas."""
    if not path or not os.path.exists(path):
        return []
    raw = json.load(open(path))
    if isinstance(raw, dict):
        raw = raw.get('documents') or raw.get('rows') or raw.get('data') or []
    out = [r['data'] if isinstance(r, dict) and isinstance(r.get('data'), dict) else r for r in raw]
    return sorted(out, key=lambda r: (r.get('fecha', ''), r.get('lote', ''), r.get('variedad', '')))


def empaquetar(a):
    k = llave(frase(), sal_de(a.repo))
    paquete = json.dumps({'plantilla': open(a.plantilla, encoding='utf-8').read(),
                          'base': json.load(open(a.base))}, ensure_ascii=False).encode('utf-8')
    iv, ct = cifrar(k, paquete)
    open(os.path.join(a.repo, 'paquete.enc'), 'wb').write(iv + ct)
    print('paquete.enc listo', len(ct), 'bytes')


ACCESO = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Cosecha — Finca El Alba</title>
<style>
:root{--bg:#faf9f5;--fg:#1f1e1b;--mut:#6b675e;--panel:#fff;--line:#e4e0d6;--acc:#3f7d5a;--bad:#c2412d}
@media (prefers-color-scheme:dark){:root{--bg:#1c1b19;--fg:#eeeae0;--mut:#a9a497;--panel:#262522;--line:#3a3833;--acc:#5ca37a;--bad:#e0664f}}
html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{min-height:100%;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}
form{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:28px;width:100%;max-width:360px;display:flex;flex-direction:column;gap:14px}
h1{font-family:Georgia,serif;font-weight:400;font-size:1.5rem;margin:0}
p{margin:0;color:var(--mut);font-size:.9rem;line-height:1.4}
input[type=password]{font:inherit;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
label{display:flex;gap:8px;align-items:center;font-size:.85rem;color:var(--mut)}
button{font:inherit;padding:10px 12px;border:0;border-radius:8px;background:var(--acc);color:#fff;cursor:pointer}
button[disabled]{opacity:.6;cursor:wait}
#err{color:var(--bad);min-height:1.2em}
</style></head>
<body><main><form id="f" hidden>
<h1>Cosecha de cacao</h1><p>Finca El Alba. Escriba la frase de acceso para ver el tablero.</p>
<input type="password" id="frase" autocomplete="current-password" aria-label="Frase de acceso" autofocus required>
<label><input type="checkbox" id="rec" checked> Recordar en este dispositivo</label>
<button id="b">Entrar</button><p id="err" role="alert"></p>
</form></main>
<script>
const SAL='__SAL__', IV='__IV__', CT='__CT__', ITER=__ITER__, CLAVE='alba_cosecha_k';
const b64=(s)=>Uint8Array.from(atob(s),(c)=>c.charCodeAt(0));
const hex=(s)=>new Uint8Array(s.match(/../g).map((h)=>parseInt(h,16)));
async function abrir(key){
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64(IV)},key,b64(CT));
  const html=new TextDecoder().decode(pt);
  document.open(); document.write(html); document.close();
}
async function derivar(frase){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(frase),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:hex(SAL),iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},true,['decrypt']);
}
const f=document.getElementById('f'), err=document.getElementById('err'), b=document.getElementById('b');
f.addEventListener('submit',async(ev)=>{
  ev.preventDefault(); err.textContent=''; b.disabled=true; b.textContent='Abriendo…';
  try{
    const key=await derivar(document.getElementById('frase').value.trim().toLowerCase().replace(/\\s+/g,' '));
    if(document.getElementById('rec').checked){
      try{ const raw=new Uint8Array(await crypto.subtle.exportKey('raw',key)); localStorage.setItem(CLAVE,btoa(String.fromCharCode(...raw))); }catch(e){}
    }
    await abrir(key);
  }catch(e){ try{localStorage.removeItem(CLAVE);}catch(_){} err.textContent='Frase incorrecta.'; b.disabled=false; b.textContent='Entrar'; }
});
(async()=>{
  if(location.protocol==='http:'&&!/^(localhost|127[.]0[.]0[.]1)$/.test(location.hostname)){ location.replace('https://'+location.host+location.pathname); return; }
  if(!(window.crypto&&crypto.subtle)){ f.hidden=false; b.disabled=true; err.textContent='Este navegador no permite abrir la página de forma segura. Use la dirección https://'+location.host; return; }
  let guardada=null; try{guardada=localStorage.getItem(CLAVE);}catch(e){}
  if(guardada){
    try{ const key=await crypto.subtle.importKey('raw',b64(guardada),{name:'AES-GCM'},false,['decrypt']); await abrir(key); return; }
    catch(e){ try{localStorage.removeItem(CLAVE);}catch(_){} }
  }
  f.hidden=false;
})();
</script></body></html>
"""


def construir(a):
    sal = sal_de(a.repo)
    k = llave(frase(), sal)
    blob = open(os.path.join(a.repo, 'paquete.enc'), 'rb').read()
    paquete = json.loads(AESGCM(k).decrypt(blob[:12], blob[12:], None))
    datos = dict(paquete['base'])
    datos['odoo_cosecha'] = filas(a.cosecha)
    datos['odoo_dias'] = filas(a.dias)
    datos['actualizado'] = a.actualizado
    for r in datos['odoo_cosecha']:
        for c in ('lote', 'variedad', 'fecha'):
            if not r.get(c):
                sys.exit(f'Fila de cosecha sin {c}: {r}')
    pagina = paquete['plantilla'].replace('/*__DATA__*/null', json.dumps(datos, ensure_ascii=False).replace('</', '<\\/'))
    iv, ct = cifrar(k, pagina.encode('utf-8'))
    salida = (ACCESO.replace('__SAL__', sal.hex()).replace('__IV__', base64.b64encode(iv).decode())
              .replace('__CT__', base64.b64encode(ct).decode()).replace('__ITER__', str(ITER)))
    open(os.path.join(a.repo, 'index.html'), 'w', encoding='utf-8').write(salida)
    if a.claro:
        open(a.claro, 'w', encoding='utf-8').write(pagina)
    open(os.path.join(a.repo, 'CNAME'), 'w').write('cosecha.fincaelalba.cr\n')
    open(os.path.join(a.repo, 'robots.txt'), 'w').write('User-agent: *\nDisallow: /\n')
    open(os.path.join(a.repo, '.nojekyll'), 'w').write('')
    print(json.dumps({'cosecha': len(datos['odoo_cosecha']), 'dias': len(datos['odoo_dias']),
                      'mazorcas_odoo': sum(float(r.get('mazorcas') or 0) for r in datos['odoo_cosecha']),
                      'bytes': len(salida)}, ensure_ascii=False))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest='modo', required=True)
    e = s.add_parser('empaquetar'); e.add_argument('--plantilla', required=True); e.add_argument('--base', required=True); e.add_argument('--repo', required=True)
    c = s.add_parser('construir'); c.add_argument('--repo', required=True); c.add_argument('--cosecha'); c.add_argument('--dias')
    c.add_argument('--actualizado', default=''); c.add_argument('--claro', help='Copia sin cifrar para revisar (no subir)')
    a = p.parse_args()
    if a.modo == 'construir' and not a.actualizado:
        from datetime import datetime, timedelta, timezone
        t = datetime.now(timezone(timedelta(hours=-6)))
        h = t.hour % 12 or 12
        a.actualizado = f"{t.day} {MES[t.month-1]} {t.year}, {h}:{t.minute:02d} {'a. m.' if t.hour < 12 else 'p. m.'}"
    (empaquetar if a.modo == 'empaquetar' else construir)(a)
