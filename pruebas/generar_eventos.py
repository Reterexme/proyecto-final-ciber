"""
Genera eventos CONTROLADOS para la Actividad 5 (analisis de registros):
  - Fuerza bruta: 6 contrasenas incorrectas para dra.ruiz (provoca bloqueo)
  - Intentos de SQLi y XSS
  - Enumeracion de expedientes ajenos (IDOR)
  - Acceso a la API sin sesion y a rutas inexistentes
Uso: python generar_eventos.py http://127.0.0.1:5001
"""
import re
import sys

import requests

URL = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5001").rstrip("/")


def sesion_con_token(ruta="/login"):
    s = requests.Session()
    m = re.search(r'name="csrf" value="([^"]+)"', s.get(URL + ruta).text)
    return s, (m.group(1) if m else "")


print("1) Fuerza bruta contra dra.ruiz (6 intentos)")
for i, pwd in enumerate(["123456", "password", "medico", "Ruiz2026", "clinica", "admin"], 1):
    s, t = sesion_con_token()
    r = s.post(URL + "/login", data={"usuario": "dra.ruiz", "password": pwd, "csrf": t})
    print(f"   intento {i}: HTTP {r.status_code}")

print("2) Intentos de SQL Injection")
s, t = sesion_con_token()
s.post(URL + "/login", data={"usuario": "admin'-- ", "password": "x", "csrf": t})
requests.get(URL + "/medicos", params={"q": "' UNION SELECT usuario, password_hash FROM usuarios-- "})

print("3) Intentos de XSS")
requests.get(URL + "/medicos", params={"q": "<script>alert(1)</script>"})
s, t = sesion_con_token()
s.post(URL + "/login", data={"usuario": "luis.garza", "password": "Paciente2#Lab", "csrf": t})
m = re.search(r'name="csrf" value="([^"]+)"', s.get(URL + "/mensajes").text)
s.post(URL + "/mensajes", data={"contenido": "<img src=x onerror=alert(document.cookie)>", "csrf": m.group(1) if m else ""})

print("4) Enumeracion de expedientes ajenos como luis.garza (IDOR)")
for pid in (1, 3, 4, 5):
    r = s.get(URL + f"/api/pacientes/{pid}")
    print(f"   /api/pacientes/{pid}: HTTP {r.status_code}")

print("5) Acceso sin sesion y rutas inexistentes")
requests.get(URL + "/api/pacientes/1")
requests.get(URL + "/admin")
requests.get(URL + "/.env")
print("Listo. Revisar logs/seguridad.log")
