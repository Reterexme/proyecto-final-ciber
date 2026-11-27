"""
Respaldo cifrado con verificacion de integridad (ejecutar con sudo).

  sudo python3 respaldo.py crear        -> respaldo .tar.gz cifrado (AES-128-CBC + HMAC, Fernet) + manifiesto SHA-256
  sudo python3 respaldo.py verificar    -> compara la carpeta actual contra el manifiesto del ultimo respaldo
  sudo python3 respaldo.py restaurar    -> restaura SOLO los archivos danados/faltantes y vuelve a verificar

Los respaldos viven en monitoreo/respaldos/ con permisos 700 (solo root): la cuenta
comprometida no puede leerlos ni borrarlos (mitiga MITRE T1490 Inhibit System Recovery).
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import time
from datetime import datetime

from cryptography.fernet import Fernet

BASE = os.path.dirname(os.path.abspath(__file__))
ORIGEN = os.path.join(BASE, "laboratorio", "servidor_archivos", "expedientes")
RESPALDOS = os.path.join(BASE, "respaldos")
LLAVE = os.path.join(RESPALDOS, "respaldo.key")
LOG = os.path.join(BASE, "logs", "respuesta.log")


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def registrar(accion, **datos):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"fecha": datetime.now().isoformat(timespec="milliseconds"), "fuente": "respaldo",
                            "accion": accion, **datos}, ensure_ascii=False) + "\n")


def llave():
    if not os.path.exists(LLAVE):
        with open(LLAVE, "wb") as f:
            f.write(Fernet.generate_key())
        os.chmod(LLAVE, 0o600)
    return Fernet(open(LLAVE, "rb").read())


def ultimo():
    archivos = sorted(f for f in os.listdir(RESPALDOS) if f.endswith(".tar.gz.enc"))
    if not archivos:
        raise SystemExit("No hay respaldos")
    nombre = archivos[-1]
    return os.path.join(RESPALDOS, nombre), os.path.join(RESPALDOS, nombre.replace(".tar.gz.enc", ".manifiesto.json"))


def crear():
    marca = time.strftime("%Y%m%d_%H%M%S")
    manifiesto = {n: sha256(os.path.join(ORIGEN, n)) for n in sorted(os.listdir(ORIGEN))}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(ORIGEN, arcname="expedientes")
    cifrado = llave().encrypt(buf.getvalue())
    destino = os.path.join(RESPALDOS, f"respaldo_{marca}.tar.gz.enc")
    with open(destino, "wb") as f:
        f.write(cifrado)
    meta = {"respaldo": os.path.basename(destino), "sha256_respaldo": hashlib.sha256(cifrado).hexdigest(),
            "archivos": manifiesto}
    with open(destino.replace(".tar.gz.enc", ".manifiesto.json"), "w") as f:
        json.dump(meta, f, indent=1)
    for p in (destino, destino.replace(".tar.gz.enc", ".manifiesto.json")):
        os.chmod(p, 0o400)
    print(f"Respaldo cifrado: {destino}")
    print(f"  archivos: {len(manifiesto)}   tamano: {len(cifrado)} bytes")
    print(f"  SHA-256 del respaldo: {meta['sha256_respaldo']}")
    registrar("RESPALDO_CREADO", respaldo=os.path.basename(destino), archivos=len(manifiesto))


def verificar(silencioso=False):
    _, man = ultimo()
    esperado = json.load(open(man))["archivos"]
    actuales = set(os.listdir(ORIGEN))
    ok, danados, faltantes = [], [], []
    for n, h in esperado.items():
        if n not in actuales:
            faltantes.append(n)
        elif sha256(os.path.join(ORIGEN, n)) != h:
            danados.append(n)
        else:
            ok.append(n)
    extra = sorted(actuales - set(esperado))
    if not silencioso:
        print(f"Verificacion contra {os.path.basename(man)}")
        print(f"  integros: {len(ok)}   modificados: {len(danados)}   faltantes: {len(faltantes)}   ajenos: {len(extra)}")
        for n in (faltantes + danados)[:6]:
            print(f"    dano: {n}")
        for n in extra[:4]:
            print(f"    ajeno: {n}")
        print("  RESULTADO:", "INTEGRO" if not (danados or faltantes or extra) else "CON DANOS")
    return ok, danados, faltantes, extra


def restaurar():
    enc, man = ultimo()
    meta = json.load(open(man))
    datos = open(enc, "rb").read()
    if hashlib.sha256(datos).hexdigest() != meta["sha256_respaldo"]:
        raise SystemExit("El respaldo fue alterado: SHA-256 no coincide. No se restaura.")
    print(f"Respaldo {os.path.basename(enc)}: SHA-256 verificado")
    _, danados, faltantes, extra = verificar(silencioso=True)
    cuarentena = os.path.join(BASE, "laboratorio", "cuarentena")
    for n in extra:  # archivos cifrados y nota de rescate: se conservan como evidencia forense
        shutil.move(os.path.join(ORIGEN, n), os.path.join(cuarentena, n))
    print(f"Movidos {len(extra)} archivos ajenos (cifrados / nota de rescate) a cuarentena")
    plano = llave().decrypt(datos)  # Fernet tambien valida el HMAC (integridad + autenticidad)
    with tarfile.open(fileobj=io.BytesIO(plano), mode="r:gz") as tar:
        for n in danados + faltantes:
            miembro = tar.extractfile(f"expedientes/{n}")
            with open(os.path.join(ORIGEN, n), "wb") as f:
                f.write(miembro.read())
    print(f"Restaurados {len(danados) + len(faltantes)} archivos desde el respaldo")
    registrar("RESTAURACION", restaurados=len(danados) + len(faltantes), ajenos_en_cuarentena=len(extra))
    verificar()


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    {"crear": crear, "verificar": verificar, "restaurar": restaurar}[sys.argv[1] if len(sys.argv) > 1 else "verificar"]()
