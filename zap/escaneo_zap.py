"""
Escaneo automatizado con OWASP ZAP (modo daemon + API).

Requisitos:
  1. ZAP 2.16 abierto (GUI o daemon) escuchando en 127.0.0.1:8090
     daemon:  zap.sh -daemon -port 8090 -config api.disablekey=true   (Linux/macOS)
              zap.bat -daemon -port 8090 -config api.disablekey=true  (Windows)
  2. pip install zaproxy requests

Uso:
  python escaneo_zap.py http://127.0.0.1:5000 vulnerable
  python escaneo_zap.py http://127.0.0.1:5001 segura

Pasos que realiza:
  a) Sesion nueva en ZAP.
  b) Navega la app A TRAVES del proxy de ZAP con un usuario de prueba, para que
     ZAP conozca las paginas autenticadas (login, medicos, mensajes, expediente, API).
  c) Spider (descubrimiento de URLs).
  d) Escaneo pasivo y escaneo activo (ataques automaticos: SQLi, XSS, etc.).
  e) Guarda reporte HTML y JSON en zap/reportes/.
"""
import json
import os
import re
import sys
import time

import requests
from zapv2 import ZAPv2

OBJETIVO = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000").rstrip("/")
NOMBRE = sys.argv[2] if len(sys.argv) > 2 else "reporte"
ZAP_PROXY = "http://127.0.0.1:8090"
SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reportes")
os.makedirs(SALIDA, exist_ok=True)

zap = ZAPv2(apikey="", proxies={"http": ZAP_PROXY, "https": ZAP_PROXY})

print(f"[a] ZAP {zap.core.version} - nueva sesion para {OBJETIVO}")
zap.core.new_session(name=NOMBRE, overwrite=True)
zap.spider.exclude_from_scan(".*/logout.*")
zap.ascan.exclude_from_scan(".*/logout.*")

print("[b] Navegando la aplicacion a traves del proxy de ZAP (usuario ana.torres)")
s = requests.Session()
s.proxies = {"http": ZAP_PROXY}


def token(ruta):
    m = re.search(r'name="csrf" value="([^"]+)"', s.get(OBJETIVO + ruta).text)
    return m.group(1) if m else ""


s.post(OBJETIVO + "/login", data={"usuario": "ana.torres", "password": "Paciente1#Lab", "csrf": token("/login")})
for ruta in ["/panel", "/medicos?q=Cardiologia", "/expediente/1", "/api/pacientes/1", "/mensajes"]:
    s.get(OBJETIVO + ruta)
s.post(OBJETIVO + "/mensajes", data={"contenido": "Hola, consulta de prueba", "csrf": token("/mensajes")})

print("[c] Spider")
sid = zap.spider.scan(OBJETIVO)
while int(zap.spider.status(sid)) < 100:
    time.sleep(2)
print(f"    URLs encontradas: {len(zap.spider.results(sid))}")

print("[d] Escaneo pasivo")
while int(zap.pscan.records_to_scan) > 0:
    time.sleep(1)

print("[d] Escaneo activo (puede tardar varios minutos)")
aid = zap.ascan.scan(OBJETIVO, recurse=True)
while int(zap.ascan.status(aid)) < 100:
    print(f"    progreso: {zap.ascan.status(aid)}%")
    time.sleep(10)

alertas = zap.core.alerts(baseurl=OBJETIVO)
with open(os.path.join(SALIDA, f"zap_{NOMBRE}.json"), "w", encoding="utf-8") as f:
    json.dump(alertas, f, indent=2, ensure_ascii=False)
with open(os.path.join(SALIDA, f"zap_{NOMBRE}.html"), "w", encoding="utf-8") as f:
    f.write(zap.core.htmlreport())

print(f"\n[e] Resumen de alertas para {OBJETIVO}")
resumen = {}
for a in alertas:
    clave = (a["risk"], a["alert"])
    resumen.setdefault(clave, set()).add(a["url"].replace(OBJETIVO, "") + (f"  [param: {a['param']}]" if a["param"] else ""))
orden = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
for (riesgo, nombre), urls in sorted(resumen.items(), key=lambda x: (orden[x[0][0]], x[0][1])):
    print(f"  {riesgo:13s} {nombre}")
    for u in sorted(urls)[:3]:
        print(f"                  {u}")
print(f"\nReportes guardados en {SALIDA}")
