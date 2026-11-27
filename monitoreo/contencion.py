"""
Acciones de CONTENCION ante ransomware (ejecutar con sudo). Se pueden lanzar
automaticamente desde monitor_ransomware.py (--contener) o a mano:

  sudo python3 contencion.py cuenta recepcion01   -> termina procesos y bloquea la cuenta comprometida
  sudo python3 contencion.py carpeta              -> deja la carpeta compartida en solo lectura
  sudo python3 contencion.py ip 127.0.0.66        -> bloquea la IP del equipo comprometido con iptables
  sudo python3 contencion.py liberar recepcion01 127.0.0.66  -> revierte (tras la recuperacion)
Cada accion queda registrada en logs/respuesta.log
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
COMPARTIDA = os.path.join(BASE, "laboratorio", "servidor_archivos", "expedientes")
LOG = os.path.join(BASE, "logs", "respuesta.log")


def registrar(accion, **datos):
    linea = {"fecha": datetime.now().isoformat(timespec="milliseconds"), "fuente": "contencion", "accion": accion, **datos}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(linea, ensure_ascii=False) + "\n")
    print(f"[contencion] {accion} {datos}")


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def cuenta(usuario):
    r = run("pkill", "-KILL", "-u", usuario)          # termina todo lo que corre con esa cuenta
    run("usermod", "-L", usuario)                       # bloquea la contrasena
    run("usermod", "-s", "/usr/sbin/nologin", usuario)  # impide nuevos inicios de sesion
    registrar("CUENTA_BLOQUEADA_Y_PROCESOS_TERMINADOS", usuario=usuario, procesos_terminados=(r.returncode == 0))


def carpeta():
    run("chown", "-R", "root:root", COMPARTIDA)
    run("chmod", "-R", "a-w", COMPARTIDA)
    registrar("CARPETA_COMPARTIDA_SOLO_LECTURA", ruta=COMPARTIDA)


def ip(direccion):
    run("iptables", "-I", "INPUT", "-s", direccion, "-j", "DROP")
    registrar("IP_BLOQUEADA_FIREWALL", ip=direccion, regla=f"iptables -I INPUT -s {direccion} -j DROP")


def liberar(usuario, direccion=None):
    run("usermod", "-U", usuario)
    run("usermod", "-s", "/bin/bash", usuario)
    run("chown", "-R", f"{usuario}:{usuario}", COMPARTIDA)
    run("chmod", "-R", "u+w", COMPARTIDA)
    if direccion:
        run("iptables", "-D", "INPUT", "-s", direccion, "-j", "DROP")
    registrar("CONTENCION_LIBERADA", usuario=usuario, ip=direccion)


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    accion, *args = sys.argv[1:]
    {"cuenta": cuenta, "carpeta": carpeta, "ip": ip, "liberar": liberar}[accion](*args)
