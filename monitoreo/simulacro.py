"""
Orquestador del SIMULACRO DE RANSOMWARE de la Clinica Alameda Norte (Ubuntu, con sudo).
Requiere la app segura corriendo en 127.0.0.1:5001.

  sudo python3 simulacro.py preparar    -> laboratorio limpio + respaldo cifrado + Snort en segundo plano
  sudo python3 simulacro.py ataque      -> actividad de red del equipo comprometido (127.0.0.66)
  sudo python3 simulacro.py ransomware  -> monitor con contencion automatica + simulador como recepcion01
  sudo python3 simulacro.py recuperar   -> verificar dano, restaurar respaldo, verificar integridad, liberar contencion
  sudo python3 simulacro.py reporte     -> detiene Snort y corre el correlador (tablero HTML)
  sudo python3 simulacro.py todo        -> todas las fases en orden
"""
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
ATACANTE = "127.0.0.66"
CUENTA = "recepcion01"


def sh(*cmd, **kw):
    return subprocess.run(cmd, cwd=BASE, **kw)


def marca(accion, detalle):
    with open(os.path.join(BASE, "logs", "respuesta.log"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"fecha": datetime.now().isoformat(timespec="milliseconds"), "fuente": "simulacro",
                            "accion": accion, "detalle": detalle}, ensure_ascii=False) + "\n")


def preparar():
    sh("pkill", "-f", "snort_lab.conf")
    for d in ("logs", "reportes", "respaldos"):
        shutil.rmtree(os.path.join(BASE, d), ignore_errors=True)
    sh(PY, "preparar_laboratorio.py")
    sh(PY, "respaldo.py", "crear")
    subprocess.Popen(["snort", "-q", "-A", "fast", "-k", "none", "-i", "lo", "-c", "snort/snort_lab.conf",
                      "-l", "logs/snort"], cwd=BASE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    r = sh("pgrep", "-f", "snort_lab.conf", capture_output=True, text=True)
    print(f"Snort IDS escuchando en la interfaz lo (PID {r.stdout.split()[0] if r.stdout else '?'})")
    marca("SIMULACRO_PREPARADO", "laboratorio, respaldo y Snort listos")


def ataque():
    marca("SIMULACRO_INYECCION_ATAQUE_RED", f"actividad maliciosa desde {ATACANTE}")
    sh(PY, "simulador/ataque_red.py", ATACANTE)


def ransomware():
    log = open(os.path.join(BASE, "logs", "monitor.out"), "w")
    mon = subprocess.Popen([PY, "-u", "monitor_ransomware.py", "--contener", CUENTA, ATACANTE], cwd=BASE,
                           stdout=log, stderr=subprocess.STDOUT)
    time.sleep(2)
    marca("SIMULACRO_INYECCION_RANSOMWARE", f"se ejecuta el simulador con la cuenta {CUENTA}")
    print(f"--- simulador (cuenta {CUENTA}) ---")
    sh("sudo", "-u", CUENTA, PY, "simulador/ransomware_simulado.py", "0.3")
    mon.wait(timeout=60)
    print("--- monitor de ransomware ---")
    print(open(os.path.join(BASE, "logs", "monitor.out")).read())


def recuperar():
    print("--- verificacion del dano ---")
    sh(PY, "respaldo.py", "verificar")
    print("\n--- prueba de la regla de firewall antes de liberar ---")
    r = sh("curl", "-s", "-m", "3", "--interface", ATACANTE, "-o", "/dev/null", "-w", "%{http_code}",
           "http://127.0.0.1:5001/login", capture_output=True, text=True)
    print(f"desde {ATACANTE}: {'BLOQUEADO (sin respuesta)' if r.stdout in ('', '000') else 'HTTP ' + r.stdout}")
    r = sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:5001/login", capture_output=True, text=True)
    print(f"desde 127.0.0.1 (equipo legitimo): HTTP {r.stdout}")
    print("\n--- restauracion ---")
    sh(PY, "respaldo.py", "restaurar")
    print("\n--- liberar contencion (tras cambio de contrasena de la cuenta) ---")
    sh(PY, "contencion.py", "liberar", CUENTA, ATACANTE)


def reporte():
    sh("pkill", "-f", "snort_lab.conf")
    time.sleep(1)
    sh(PY, "correlador.py")


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)  # que los mensajes salgan en orden
    if os.geteuid() != 0:
        raise SystemExit("Ejecutar con sudo")
    fase = sys.argv[1] if len(sys.argv) > 1 else "todo"
    fases = {"preparar": preparar, "ataque": ataque, "ransomware": ransomware, "recuperar": recuperar, "reporte": reporte}
    for nombre in (fases if fase == "todo" else [fase]):
        print(f"\n===== FASE: {nombre.upper()} =====")
        fases[nombre]()
