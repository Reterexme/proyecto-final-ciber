"""
Analiza logs/seguridad.log (JSON por linea) y resume lo que un analista
necesita para detectar un incidente: que paso, cuantas veces, desde donde,
contra quien, y que alertas deben levantarse.
Uso: python analizar_logs.py ../app_segura/logs/seguridad.log
"""
import json
import sys
from collections import Counter, defaultdict

RUTA = sys.argv[1] if len(sys.argv) > 1 else "../app_segura/logs/seguridad.log"
eventos = [json.loads(l) for l in open(RUTA, encoding="utf-8") if l.strip()]

print(f"Archivo: {RUTA}   Eventos: {len(eventos)}\n")
print("Eventos por tipo y severidad")
for (tipo, sev), n in Counter((e["evento"], e["severidad"]) for e in eventos).most_common():
    print(f"  {n:3d}  {sev:6s} {tipo}")

print("\nIPs con eventos de severidad ALTA")
for ip, n in Counter(e["ip"] for e in eventos if e["severidad"] == "ALTA").items():
    print(f"  {ip}: {n}")

print("\nReglas de deteccion")
fallidos = Counter(e.get("objetivo") for e in eventos if e["evento"] == "LOGIN_FALLIDO")
for u, n in fallidos.items():
    if n >= 5:
        print(f"  [ALERTA ALTA] Posible fuerza bruta contra '{u}': {n} intentos fallidos (MITRE T1110)")
for e in eventos:
    if e["evento"] == "CUENTA_BLOQUEADA":
        print(f"  [ALERTA ALTA] Cuenta '{e['objetivo']}' bloqueada a las {e['fecha']}")
        break
idor = defaultdict(set)
for e in eventos:
    if e["evento"] == "ACCESO_DENEGADO_IDOR":
        idor[e["usuario"]].add(e["recurso"])
for u, recursos in idor.items():
    print(f"  [ALERTA ALTA] '{u}' intento ver {len(recursos)} expedientes ajenos: {sorted(recursos)} (enumeracion / BOLA)")
for e in eventos:
    if e["evento"].startswith("ENTRADA_SOSPECHOSA"):
        print(f"  [ALERTA {e['severidad']}] {e['evento']} en '{e['campo']}' desde {e['ip']} por {e['usuario']}: {e['valor'][:50]}")
