"""
Portal de pacientes - Clinica Alameda Norte (VERSION VULNERABLE)
================================================================
SOLO PARA LABORATORIO. Contiene vulnerabilidades INTENCIONALES:
  1. SQL Injection   -> /login  y  /medicos?q=
  2. XSS             -> /medicos?q= (reflejado) y /mensajes (almacenado)
  3. IDOR / BOLA     -> /expediente/<id>  y  /api/pacientes/<id>
No exponer a ninguna red: escucha solo en 127.0.0.1.
"""
import hashlib
import logging
import os
import sqlite3

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "clinica.db")
LOGS = os.path.join(BASE, "logs")
os.makedirs(LOGS, exist_ok=True)

app = Flask(__name__)
app.secret_key = "clave-fija-de-laboratorio"  # (mala practica, a proposito)
# Mala practica a proposito: la cookie de sesion se puede leer desde JavaScript
app.config["SESSION_COOKIE_HTTPONLY"] = False

# Unico registro: el log de acceso por defecto de Flask/Werkzeug
logging.basicConfig(
    filename=os.path.join(LOGS, "acceso.log"),
    level=logging.INFO,
    format="%(asctime)s %(message)s",
)


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


@app.route("/")
def inicio():
    return redirect(url_for("panel") if "usuario" in session else url_for("login"))


# ---------------------------------------------------------------- 1) SQLi
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "")
        pwd_hash = hashlib.sha256(request.form.get("password", "").encode()).hexdigest()
        # VULNERABLE: la entrada del usuario se concatena dentro del SQL
        consulta = (
            f"SELECT * FROM usuarios WHERE usuario = '{usuario}' "
            f"AND password_hash = '{pwd_hash}'"
        )
        app.logger.info("SQL ejecutado: %s", consulta)
        try:
            fila = db().execute(consulta).fetchone()
        except sqlite3.Error as e:
            return render_template("login.html", error=f"Error SQL: {e}"), 500
        if fila:
            session["usuario"] = fila["usuario"]
            session["rol"] = fila["rol"]
            session["paciente_id"] = fila["paciente_id"]
            return redirect(url_for("panel"))
        error = "Usuario o contrasena incorrectos"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/panel")
def panel():
    if "usuario" not in session:
        return redirect(url_for("login"))
    return render_template("panel.html")


@app.route("/medicos")
def medicos():
    q = request.args.get("q", "")
    # VULNERABLE (SQLi): concatenacion en LIKE
    consulta = f"SELECT nombre, especialidad FROM medicos WHERE especialidad LIKE '%{q}%'"
    try:
        filas = db().execute(consulta).fetchall()
        error = None
    except sqlite3.Error as e:
        filas, error = [], f"Error SQL: {e}"
    # VULNERABLE (XSS reflejado): la plantilla imprime q con |safe
    return render_template("medicos.html", q=q, filas=filas, error=error)


# ---------------------------------------------------------------- 2) XSS almacenado
@app.route("/mensajes", methods=["GET", "POST"])
def mensajes():
    if "usuario" not in session:
        return redirect(url_for("login"))
    con = db()
    if request.method == "POST":
        con.execute(
            "INSERT INTO mensajes (autor, contenido) VALUES (?, ?)",
            (session["usuario"], request.form.get("contenido", "")),
        )
        con.commit()
    filas = con.execute("SELECT * FROM mensajes ORDER BY id DESC").fetchall()
    # VULNERABLE: la plantilla muestra el contenido con |safe
    return render_template("mensajes.html", filas=filas)


# ---------------------------------------------------------------- 3) IDOR / BOLA
@app.route("/expediente/<int:pid>")
def expediente(pid):
    if "usuario" not in session:
        return redirect(url_for("login"))
    # VULNERABLE: solo verifica que haya sesion, NO que el expediente sea suyo
    p = db().execute("SELECT * FROM pacientes WHERE id = ?", (pid,)).fetchone()
    if not p:
        return "No encontrado", 404
    return render_template("expediente.html", p=p)


@app.route("/api/pacientes/<int:pid>")
def api_paciente(pid):
    if "usuario" not in session:
        return jsonify(error="no autenticado"), 401
    # VULNERABLE (BOLA): cualquier usuario autenticado obtiene cualquier objeto
    p = db().execute("SELECT * FROM pacientes WHERE id = ?", (pid,)).fetchone()
    if not p:
        return jsonify(error="no encontrado"), 404
    return jsonify(dict(p))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
