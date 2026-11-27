"""
Monitor de integridad / deteccion de ransomware en la carpeta compartida.

Reglas de deteccion (cualquiera dispara la alerta):
  R1  El archivo canario fue modificado o desaparecio
  R2  Aparece una extension de ransomware conocida o desconocida masiva (.locked, .alameda_locked, .enc ...)
  R3  Aparece una nota de rescate (LEEME, README, RESCATE, DECRYPT ...)
  R4  Mas de 5 archivos cambiados en una ventana de 10 segundos
  R5  Archivos nuevos/modificados con entropia > 7.2 bits/byte (contenido cifrado)

Uso:
  sudo python3 monitor_ransomware.py                 -> solo detecta y alerta
  sudo python3 monitor_ransomware.py --contener recepcion01 127.0.0.66
       -> al detectar, ejecuta contencion automatica (cuenta, carpeta, IP)
Las alertas van a logs/alertas_ransomware.log (JSON por linea).
"""
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from collections import Counter, deque

BASE = os.path.dirname(os.path.abspath(__file__))
CARPETA = os.path.join(BASE, "laboratorio", "servidor_archivos", "expedientes")
CANARIO = "000_canario_no_modificar.txt"
LOG = os.path.join(BASE, "logs", "alertas_ransomware.log")
EXT_SOSPECHOSAS = re.compile(r"\.(locked|alameda_locked|enc|crypt|encrypted|ryk|lockbit)$", re.I)
NOTA = re.compile(r"(leeme|readme|rescate|decrypt|restore).*\.(txt|html)$", re.I)
UMBRAL_CAMBIOS, VENTANA = 5, 10


def entropia(ruta):
    try:
        datos = open(ruta, "rb").read(4096)
    except OSError:
        return 0.0
    if not datos:
        return 0.0
    c = Counter(datos)
    return -sum(n / len(datos) * math.log2(n / len(datos)) for n in c.values())


def foto():
    estado = {}
    for n in os.listdir(CARPETA):
        try:
            estado[n] = hashlib.sha256(open(os.path.join(CARPETA, n), "rb").read()).hexdigest()
        except OSError:
            pass
    return estado


def alerta(regla, detalle, severidad="CRITICA"):
    evento = {"fecha": datetime.now().isoformat(timespec="milliseconds"), "fuente": "monitor_ransomware",
              "evento": "POSIBLE_RANSOMWARE", "regla": regla, "severidad": severidad,
              "mitre": "T1486 Data Encrypted for Impact", "detalle": detalle}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(evento, ensure_ascii=False) + "\n")
    print(f"[ALERTA {severidad}] {regla}: {detalle}", flush=True)


def main():
    contener = "--contener" in sys.argv
    usuario = ip = None
    if contener:
        i = sys.argv.index("--contener")
        usuario = sys.argv[i + 1]
        ip = sys.argv[i + 2] if len(sys.argv) > i + 2 else None
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    base = foto()
    print(f"[monitor] Linea base: {len(base)} archivos en {CARPETA}", flush=True)
    print(f"[monitor] Contencion automatica: {'SI (' + usuario + ')' if contener else 'NO'}", flush=True)
    cambios = deque()
    disparado = False
    while True:
        time.sleep(0.5)
        actual = foto()
        ahora = time.time()
        nuevos = set(actual) - set(base)
        borrados = set(base) - set(actual)
        modificados = {n for n in set(actual) & set(base) if actual[n] != base[n]}
        for n in nuevos | borrados | modificados:
            cambios.append((ahora, n))
        while cambios and ahora - cambios[0][0] > VENTANA:
            cambios.popleft()

        reglas = []
        if CANARIO in borrados or CANARIO in modificados:
            reglas.append(("R1 canario", f"el archivo senuelo {CANARIO} fue alterado"))
        ext = [n for n in nuevos if EXT_SOSPECHOSAS.search(n)]
        if ext:
            reglas.append(("R2 extension", f"{len(ext)} archivos con extension sospechosa, p. ej. {ext[0]}"))
        notas = [n for n in nuevos if NOTA.search(n)]
        if notas:
            reglas.append(("R3 nota de rescate", f"aparecio {notas[0]}"))
        if len(cambios) > UMBRAL_CAMBIOS:
            reglas.append(("R4 cambios masivos", f"{len(cambios)} cambios en {VENTANA} s"))
        altas = [n for n in nuevos | modificados if entropia(os.path.join(CARPETA, n)) > 7.2]
        if altas:
            reglas.append(("R5 entropia", f"{len(altas)} archivos con contenido de alta entropia (cifrado)"))

        for regla, detalle in reglas:
            alerta(regla, detalle)
        if reglas and contener and not disparado:
            disparado = True
            t0 = time.time()
            py = sys.executable
            subprocess.run([py, os.path.join(BASE, "contencion.py"), "cuenta", usuario])
            subprocess.run([py, os.path.join(BASE, "contencion.py"), "carpeta"])
            if ip:
                subprocess.run([py, os.path.join(BASE, "contencion.py"), "ip", ip])
            print(f"[monitor] Contencion completada en {time.time() - t0:.2f} s", flush=True)
        base = actual
        if disparado and not reglas:
            # tras contener, seguir vigilando unos segundos y terminar
            if time.time() - t0 > 5:
                print("[monitor] Sin actividad nueva tras la contencion. Fin del monitoreo.", flush=True)
                break


if __name__ == "__main__":
    main()
