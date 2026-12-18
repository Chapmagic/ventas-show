#!/usr/bin/env python3
"""Lee los pedidos del panel de organizador de Atrápalo y publica una página
con las ventas de cada show, cifrada con una clave.

Secretos que usa (se cargan en GitHub, nunca en el código):
  ATRAPALO_USUARIO, ATRAPALO_CONTRASENA  -> login del panel
  CLAVE   -> clave de la página (ve todos los shows de la cuenta)
  CLAVES  -> opcional, para varios artistas: JSON {"clave": ["parte del nombre del show", ...]}
"""
import base64
import hashlib
import json
import os
import re
import shutil
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

LOGIN_URL = "https://eventos.atrapalo.com/login/"
ITERACIONES = 200_000
TZ = ZoneInfo("Europe/Madrid")
RAIZ = Path(__file__).resolve().parent
SALIDA = RAIZ / "site"

FECHA_RE = re.compile(r"^\d{2}-\d{2}-\d{2} \d{2}:\d{2} h$")
LOC_RE = re.compile(r"^[A-Z]{0,3}\d{6,}$")

# Nota: el log de GitHub es público si el repositorio es público.
# Por eso este programa nunca imprime nombres, cifras de ventas ni claves.


def fallar(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def parse_fecha(texto):
    try:
        return datetime.strptime(texto.replace(" h", "").strip(), "%d-%m-%y %H:%M")
    except ValueError:
        return None


# ---------- Lectura del panel ----------

JS_FILAS = r"""
() => {
  const norm = s => (s || '').replace(/\s+/g, ' ').trim();
  const res = [];
  for (const f of document.querySelectorAll('tr, [role="row"]')) {
    const celdas = [...f.querySelectorAll('td, [role="cell"], [role="gridcell"]')]
      .map(c => norm(c.innerText));
    if (celdas.length >= 7 && /^[A-Z]{0,3}\d{6,}$/.test(celdas[0])) res.push(celdas);
  }
  if (res.length) return {modo: 'tabla', filas: res};
  return {modo: 'texto', texto: document.body.innerText};
}
"""


def interpretar(celdas, modo):
    """Convierte las celdas de una fila de 'Pedidos' en un pedido (sin datos del comprador)."""
    loc = celdas[0].strip()
    resto = [c.strip() for c in celdas[1:]]
    fechas = [i for i, c in enumerate(resto) if FECHA_RE.match(c)]
    if len(fechas) < 2:
        return None
    i_evento, i_pedido = fechas[0], fechas[1]
    evento = " ".join(c for c in resto[:i_evento] if c)
    entradas = None
    # En la tabla, la columna 7 es "Pax".
    if modo == "tabla" and len(celdas) > 6 and re.fullmatch(r"\d{1,4}", celdas[6].strip()):
        entradas = int(celdas[6])
    else:
        for c in resto[i_pedido + 1:]:
            if re.fullmatch(r"\d{1,4}", c):
                entradas = int(c)
                break
    if not evento or entradas is None:
        return None
    return {
        "localizador": loc,
        "evento": evento,
        "fecha_evento": resto[i_evento],
        "fecha_pedido": resto[i_pedido],
        "entradas": entradas,
    }


def filas_de_texto(texto):
    lineas = [l.strip() for l in texto.splitlines() if l.strip()]
    inicios = [i for i, l in enumerate(lineas) if LOC_RE.match(l)]
    for n, i in enumerate(inicios):
        fin = inicios[n + 1] if n + 1 < len(inicios) else len(lineas)
        yield lineas[i:fin]


def leer_pagina(page):
    r = page.evaluate(JS_FILAS)
    filas = r["filas"] if r["modo"] == "tabla" else list(filas_de_texto(r["texto"]))
    pedidos = [p for p in (interpretar(f, r["modo"]) for f in filas) if p]
    return r["modo"], pedidos


def siguiente_pagina(page):
    cands = page.locator(
        'button[aria-label*="iguiente" i], button[aria-label*="next" i], '
        'a[aria-label*="iguiente" i], a[aria-label*="next" i]'
    )
    for i in range(cands.count() - 1, -1, -1):
        b = cands.nth(i)
        try:
            if b.is_visible() and b.is_enabled() and b.get_attribute("aria-disabled") != "true":
                b.click()
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(1500)
                return True
        except Exception:
            continue
    return False


def leer_pedidos(usuario, contrasena):
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

    endpoints = set()
    with sync_playwright() as pw:
        nav = pw.chromium.launch()
        page = nav.new_page(locale="es-ES", viewport={"width": 1400, "height": 1000})
        page.on(
            "response",
            lambda r: endpoints.add(urlparse(r.url).path)
            if "json" in (r.headers.get("content-type") or "") and "atrapalo" in r.url
            else None,
        )

        # 1. Login
        page.goto(LOGIN_URL, wait_until="domcontentloaded")
        clave_campo = page.locator('input[type="password"]').first
        try:
            clave_campo.wait_for(timeout=30000)
        except PWTimeout:
            fallar("No encontré el formulario de login.")
        # Campo de usuario: primero por su etiqueta, si no el campo de texto visible anterior a la contraseña
        campo_usuario = page.get_by_label(re.compile("usuario|email|correo", re.I))
        if not campo_usuario.count():
            campo_usuario = page.locator(
                'input:visible:not([type="password"]):not([type="hidden"])'
                ':not([type="checkbox"]):not([type="submit"]):not([type="search"])'
            )
        campos_visibles = page.locator('input:visible').count()
        campo_usuario.first.fill(usuario)
        clave_campo.fill(contrasena)
        boton = page.get_by_role("button", name=re.compile("entrar|acceder|iniciar", re.I))
        if not boton.count():
            boton = page.locator('input[type="submit"], button[type="submit"]')
        if boton.count():
            boton.first.click()
        else:
            clave_campo.press("Enter")
        try:
            page.wait_for_url(lambda u: "/login" not in u, timeout=30000)
        except PWTimeout:
            # Diagnóstico sin datos privados: dónde quedó y qué mensaje muestra la página
            # La captura se publica en GitHub: antes se borran los campos para que no se vea el usuario.
            page.evaluate("() => document.querySelectorAll('input').forEach(i => { i.value = ''; })")
            page.screenshot(path=str(RAIZ / "login-fallido.png"), full_page=True)
            avisos = page.evaluate(r"""() => [...document.querySelectorAll('body *')]
                .filter(e => e.children.length === 0 && e.offsetParent !== null)
                .map(e => e.innerText.trim())
                .filter(t => t && t.length < 200 && /incorrect|inv[aá]lid|error|no existe|bloque|intent/i.test(t))
                .slice(0, 5)""")
            print("Diagnóstico login:")
            print("  página:", urlparse(page.url).path, "| título:", page.title())
            print("  campos visibles:", campos_visibles, "| etiqueta usuario encontrada:",
                  bool(page.get_by_label(re.compile("usuario|email|correo", re.I)).count()))
            print("  mensajes:", avisos or "ninguno")
            fallar("No pude iniciar sesión. Revisá los secretos ATRAPALO_USUARIO y ATRAPALO_CONTRASENA.")
        print("Login: OK")

        # 2. Pedidos -> Buscar
        try:
            page.get_by_text("Pedidos", exact=True).first.click(timeout=30000)
            page.wait_for_load_state("networkidle")
            page.get_by_role("button", name=re.compile("buscar", re.I)).first.click(timeout=30000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(2000)
        except PWTimeout:
            fallar("No pude abrir la sección Pedidos o el botón Buscar.")
        print("Página de pedidos:", urlparse(page.url).path)

        # 3. Leer todas las páginas de resultados
        pedidos, paginas, modo = {}, 0, "?"
        for _ in range(100):
            modo, nuevos = leer_pagina(page)
            paginas += 1
            antes = len(pedidos)
            for p in nuevos:
                pedidos[p["localizador"]] = p
            if len(pedidos) == antes or not siguiente_pagina(page):
                break

        if not pedidos:
            filas = page.evaluate("() => document.querySelectorAll('tr, [role=\"row\"]').length")
            fallar(f"No encontré pedidos (modo={modo}, filas en pantalla={filas}). "
                   "Puede que el panel haya cambiado.")
        print(f"Lectura: OK (modo {modo}, páginas leídas: {paginas})")
        if endpoints:
            print("Direcciones de datos vistas:", ", ".join(sorted(endpoints)))
        nav.close()
    return list(pedidos.values())


# ---------- Datos y página ----------

def armar_datos(pedidos, filtro=None):
    hoy = datetime.now(TZ).date()
    shows = defaultdict(lambda: {"funciones": defaultdict(lambda: {"entradas": 0, "pedidos": 0}),
                                 "ventas": []})
    for p in pedidos:
        if filtro and not any(f.lower() in p["evento"].lower() for f in filtro):
            continue
        s = shows[p["evento"]]
        fn = s["funciones"][p["fecha_evento"]]
        fn["entradas"] += p["entradas"]
        fn["pedidos"] += 1
        s["ventas"].append({"fecha_pedido": p["fecha_pedido"], "funcion": p["fecha_evento"],
                            "entradas": p["entradas"]})

    salida = []
    for nombre, s in sorted(shows.items()):
        funciones = sorted(({"funcion": k, **v} for k, v in s["funciones"].items()),
                           key=lambda f: parse_fecha(f["funcion"]) or datetime.max)
        ventas = sorted(s["ventas"], key=lambda v: parse_fecha(v["fecha_pedido"]) or datetime.min,
                        reverse=True)
        hoy_n = sum(v["entradas"] for v in ventas
                    if (d := parse_fecha(v["fecha_pedido"])) and d.date() == hoy)
        salida.append({
            "nombre": nombre,
            "entradas": sum(f["entradas"] for f in funciones),
            "pedidos": sum(f["pedidos"] for f in funciones),
            "hoy": hoy_n,
            "funciones": funciones,
            "ultimas_ventas": ventas[:15],
        })
    return {"actualizado": datetime.now(TZ).strftime("%d/%m/%Y %H:%M"), "shows": salida}


def nombre_archivo(clave):
    return hashlib.sha256(("ventas-shows:" + clave).encode()).hexdigest()[:40] + ".json"


def cifrar(datos, clave):
    sal, iv = os.urandom(16), os.urandom(12)
    k = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sal,
                   iterations=ITERACIONES).derive(clave.encode())
    ct = AESGCM(k).encrypt(iv, json.dumps(datos, ensure_ascii=False).encode(), None)
    b64 = lambda x: base64.b64encode(x).decode()
    return {"v": 1, "iter": ITERACIONES, "sal": b64(sal), "iv": b64(iv), "datos": b64(ct)}


def leer_claves():
    if os.environ.get("CLAVES", "").strip():
        try:
            claves = json.loads(os.environ["CLAVES"])
        except json.JSONDecodeError:
            fallar("El secreto CLAVES no es un JSON válido.")
    elif os.environ.get("CLAVE", "").strip():
        claves = {os.environ["CLAVE"].strip(): None}
    else:
        fallar("Falta el secreto CLAVE.")
    for c in claves:
        if len(c.strip()) < 12:
            fallar("Cada clave tiene que tener al menos 12 caracteres.")
    return {c.strip(): f for c, f in claves.items()}


def publicar(pedidos, claves):
    if SALIDA.exists():
        shutil.rmtree(SALIDA)
    (SALIDA / "datos").mkdir(parents=True)
    shutil.copy(RAIZ / "index.html", SALIDA / "index.html")
    (SALIDA / ".nojekyll").write_text("")
    for clave, filtro in claves.items():
        datos = armar_datos(pedidos, filtro)
        (SALIDA / "datos" / nombre_archivo(clave)).write_text(json.dumps(cifrar(datos, clave)))
    print(f"Página: OK ({len(claves)} clave(s))")


def main():
    usuario = os.environ.get("ATRAPALO_USUARIO", "").strip()
    contrasena = os.environ.get("ATRAPALO_CONTRASENA", "")
    if not usuario or not contrasena:
        fallar("Faltan los secretos ATRAPALO_USUARIO y ATRAPALO_CONTRASENA.")
    claves = leer_claves()
    pedidos = leer_pedidos(usuario, contrasena)
    publicar(pedidos, claves)


if __name__ == "__main__":
    main()
