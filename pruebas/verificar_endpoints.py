"""
Verifica que la aplicacion y sus endpoints respondan (Actividad 1).
Uso: python verificar_endpoints.py http://127.0.0.1:5000
"""
import re
import sys

import requests

URL = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000").rstrip("/")
s = requests.Session()
html = s.get(URL + "/login").text
m = re.search(r'name="csrf" value="([^"]+)"', html)
s.post(URL + "/login", data={"usuario": "ana.torres", "password": "Paciente1#Lab", "csrf": m.group(1) if m else ""})

ENDPOINTS = [
    ("GET", "/login", "Formulario de inicio de sesion"),
    ("GET", "/panel", "Panel del usuario autenticado"),
    ("GET", "/medicos?q=Cardiologia", "Busqueda de medicos"),
    ("GET", "/mensajes", "Mensajes a la clinica"),
    ("GET", "/expediente/1", "Expediente propio (HTML)"),
    ("GET", "/api/pacientes/1", "Expediente propio (API JSON)"),
    ("GET", "/logout", "Cerrar sesion"),
]
print(f"Aplicacion: {URL}   (sesion: ana.torres)\n")
print(f"{'METODO':7s}{'ENDPOINT':26s}{'HTTP':6s}DESCRIPCION")
for metodo, ruta, desc in ENDPOINTS:
    r = s.request(metodo, URL + ruta, allow_redirects=False)
    print(f"{metodo:7s}{ruta:26s}{r.status_code:<6d}{desc}")
