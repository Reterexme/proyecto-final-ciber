"""
Crea la base de datos SQLite de laboratorio con DATOS FICTICIOS
de la Clinica Alameda Norte.

Uso:  python init_db.py            -> crea clinica.db en esta carpeta
Las contrasenas son de laboratorio y solo existen en este entorno local.
"""
import os
import sqlite3

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "clinica.db")


from werkzeug.security import generate_password_hash


def h(pwd: str) -> str:
    # Version segura: hash con sal y muchas iteraciones (scrypt de Werkzeug)
    return generate_password_hash(pwd)


USUARIOS = [
    # usuario, contrasena (ficticia), rol, paciente_id
    ("admin", "Admin#Lab2026", "admin", None),
    ("dra.ruiz", "Medico#Lab2026", "medico", None),
    ("ana.torres", "Paciente1#Lab", "paciente", 1),
    ("luis.garza", "Paciente2#Lab", "paciente", 2),
    ("maria.lopez", "Paciente3#Lab", "paciente", 3),
]

PACIENTES = [
    (1, "Ana Torres (ficticia)", "1990-04-12", "Hipertension controlada", "Penicilina", "81-0000-0001"),
    (2, "Luis Garza (ficticio)", "1985-09-30", "Diabetes tipo 2", "Ninguna", "81-0000-0002"),
    (3, "Maria Lopez (ficticia)", "2001-01-22", "Asma leve", "Polen", "81-0000-0003"),
]

MEDICOS = [
    ("Dra. Sofia Ruiz", "Medicina interna"),
    ("Dr. Hector Salinas", "Cardiologia"),
    ("Dra. Paula Trevino", "Pediatria"),
    ("Dr. Raul Cantu", "Neumologia"),
]


def main():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY,
            usuario TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            rol TEXT NOT NULL,
            paciente_id INTEGER
        );
        CREATE TABLE pacientes (
            id INTEGER PRIMARY KEY,
            nombre TEXT, fecha_nac TEXT, diagnostico TEXT,
            alergias TEXT, telefono TEXT
        );
        CREATE TABLE medicos (
            id INTEGER PRIMARY KEY,
            nombre TEXT, especialidad TEXT
        );
        CREATE TABLE intentos_login (
            usuario TEXT, ip TEXT, fecha REAL
        );
        CREATE TABLE mensajes (
            id INTEGER PRIMARY KEY,
            autor TEXT, contenido TEXT,
            fecha TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    for u, p, rol, pid in USUARIOS:
        cur.execute(
            "INSERT INTO usuarios (usuario, password_hash, rol, paciente_id) VALUES (?,?,?,?)",
            (u, h(p), rol, pid),
        )
    cur.executemany("INSERT INTO pacientes VALUES (?,?,?,?,?,?)", PACIENTES)
    cur.executemany("INSERT INTO medicos (nombre, especialidad) VALUES (?,?)", MEDICOS)
    cur.execute(
        "INSERT INTO mensajes (autor, contenido) VALUES (?,?)",
        ("recepcion", "Bienvenidos al portal de pacientes de Clinica Alameda Norte."),
    )
    con.commit()
    con.close()
    print(f"Base de datos creada: {DB}")


if __name__ == "__main__":
    main()
