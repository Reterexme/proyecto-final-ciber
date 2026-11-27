"""
Prepara el laboratorio de la Parte B (Ubuntu, ejecutar con sudo):
  - Crea la cuenta de laboratorio 'recepcion01' (simula la PC de recepcion que se compromete)
  - Crea la carpeta compartida del servidor de archivos con expedientes FICTICIOS
  - Coloca un archivo canario (senuelo) que nadie deberia modificar
  - Crea carpetas de logs y respaldos (solo root puede escribir en respaldos)
Uso: sudo python3 preparar_laboratorio.py
"""
import os
import random
import shutil
import subprocess

BASE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(BASE, "laboratorio")
COMPARTIDA = os.path.join(LAB, "servidor_archivos", "expedientes")
RESPALDOS = os.path.join(BASE, "respaldos")
LOGS = os.path.join(BASE, "logs")
USUARIO = "recepcion01"

NOMBRES = ["Ana", "Luis", "Maria", "Jorge", "Sofia", "Pedro", "Lucia", "Raul", "Elena", "Diego"]
APELLIDOS = ["Torres", "Garza", "Lopez", "Trevino", "Salinas", "Cantu", "Ruiz", "Villarreal"]
DIAG = ["Hipertension", "Diabetes tipo 2", "Asma leve", "Control prenatal", "Migrana", "Chequeo general"]


def main():
    if os.geteuid() != 0:
        raise SystemExit("Ejecutar con sudo")
    if subprocess.run(["id", USUARIO], capture_output=True).returncode != 0:
        subprocess.run(["useradd", "-M", "-s", "/bin/bash", USUARIO], check=True)
        print(f"Cuenta de laboratorio creada: {USUARIO}")
    subprocess.run(["usermod", "-U", USUARIO], capture_output=True)  # por si quedo bloqueada

    shutil.rmtree(LAB, ignore_errors=True)
    os.makedirs(COMPARTIDA)
    os.makedirs(os.path.join(LAB, "cuarentena"))
    os.makedirs(os.path.join(LOGS, "snort"), exist_ok=True)
    os.makedirs(RESPALDOS, exist_ok=True)
    os.chmod(RESPALDOS, 0o700)  # solo root: la cuenta comprometida no puede borrar respaldos
    os.chmod(BASE, 0o755)
    os.chmod(LOGS, 0o755)

    # Archivo canario: nombre que se procesa primero en orden alfabetico
    with open(os.path.join(COMPARTIDA, "000_canario_no_modificar.txt"), "w") as f:
        f.write("ARCHIVO SENUELO. Si cambia, hay un proceso cifrando la carpeta.\n")

    random.seed(2026)
    for i in range(1, 41):
        nombre = f"{random.choice(NOMBRES)} {random.choice(APELLIDOS)} (ficticio)"
        with open(os.path.join(COMPARTIDA, f"expediente_{i:03d}.txt"), "w") as f:
            f.write(f"CLINICA ALAMEDA NORTE - EXPEDIENTE FICTICIO {i:03d}\n")
            f.write(f"Paciente: {nombre}\nDiagnostico: {random.choice(DIAG)}\n")
            f.write("Notas: " + "dato clinico de prueba. " * 20 + "\n")
    with open(os.path.join(COMPARTIDA, "agenda_citas.csv"), "w") as f:
        f.write("fecha,paciente,medico\n")
        for d in range(1, 21):
            f.write(f"2026-12-{d:02d},Paciente {d:03d},Dra. Ruiz\n")

    subprocess.run(["chown", "-R", f"{USUARIO}:{USUARIO}", os.path.join(LAB, "servidor_archivos")], check=True)
    os.chmod(LAB, 0o755)
    n = len(os.listdir(COMPARTIDA))
    print(f"Carpeta compartida: {COMPARTIDA}  ({n} archivos ficticios, duenio {USUARIO})")
    print(f"Carpeta de respaldos (solo root): {RESPALDOS}")


if __name__ == "__main__":
    main()
