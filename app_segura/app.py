"""
Portal de pacientes - Clinica Alameda Norte (VERSION SEGURA)
============================================================
Misma funcionalidad que app_vulnerable, con las correcciones:
  1. SQL Injection -> consultas parametrizadas (?), nunca f-strings en SQL
  2. XSS           -> autoescape de Jinja (sin |safe) + cabecera CSP + cookies HttpOnly
  3. IDOR / BOLA   -> funcion puede_ver_paciente() valida dueno/rol en cada recurso
Controles adicionales:
  - Contrasenas con hash scrypt (sal) de Werkzeug
  - Bloqueo de cuenta tras 5 intentos fallidos en 15 minutos
  - Token CSRF en formularios
  - Registro de seguridad en JSON (logs/seguridad.log) para deteccion de incidentes
"""
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "clinica.db")
LOGS = os.path.join(BASE, "logs")
os.makedirs(LOGS, exist_ok=True)

MAX_INTENTOS = 5
VENTANA_SEG = 15 * 60

app = Flask(__name__)
# La clave se toma de una variable de entorno; si no existe, se genera al azar.
app.secret_key = os.environ.get("CLINICA_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # JavaScript no puede leer la cookie de sesion
    SESSION_COOKIE_SAMESITE="Lax",  # mitiga CSRF
    # SESSION_COOKIE_SECURE=True,   # activar cuando se sirva con HTTPS
)

# ------------------------------------------------------------ registro de seguridad
seg_log = logging.getLogger("seguridad")
seg_log.setLevel(logging.INFO)
seg_log.propagate = False  # solo al archivo, no a la consola
_fh = logging.FileHandler(os.path.join(LOGS, "seguridad.log"), encoding="utf-8")
_fh.setFormatter(logging.Formatter("%(message)s"))
seg_log.addHandler(_fh)

PATRONES_SOSPECHOSOS = {
    "SQLI": re.compile(r"('|--|;|/\*|\bunion\b|\bselect\b|\bor\b\s+\d+=\d+)", re.I),
    "XSS": re.compile(r"(<\s*script|onerror\s*=|onload\s*=|javascript:|<\s*img|<\s*svg)", re.I),
}


def evento(tipo, severidad="INFO", **datos):
    """Escribe un evento de seguridad en formato JSON (una linea por evento)."""
    registro = {
        "fecha": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "evento": tipo,
        "severidad": severidad,
        "ip": request.remote_addr,
        "usuario": session.get("usuario", "-"),
        "metodo": request.method,
        "ruta": request.path,
        **datos,
    }
    seg_log.info(json.dumps(registro, ensure_ascii=False))


def revisar_entrada(campo, valor):
    """No bloquea: detecta y registra entradas con patrones de ataque."""
    for tipo, patron in PATRONES_SOSPECHOSOS.items():
        if valor and patron.search(valor):
            evento(f"ENTRADA_SOSPECHOSA_{tipo}", "ALTA", campo=campo, valor=valor[:120])


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


# ------------------------------------------------------------ CSRF y cabeceras
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def validar_csrf():
    if request.method == "POST":
        if request.form.get("csrf") != session.get("csrf"):
            evento("CSRF_INVALIDO", "MEDIA")
            abort(400)


@app.after_request
def cabeceras_seguridad(resp):
    # CSP: solo se permite JavaScript propio; los <script> inyectados no se ejecutan
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Server"] = "servidor"  # no revelar version de Werkzeug/Python
    return resp


@app.errorhandler(403)
def prohibido(_):
    return render_template("error.html", codigo=403, texto="No tienes permiso para ver este recurso."), 403


@app.errorhandler(404)
def no_encontrado(_):
    evento("RECURSO_NO_ENCONTRADO", "BAJA")
    return render_template("error.html", codigo=404, texto="Recurso no encontrado."), 404


def requiere_sesion(f):
    @wraps(f)
    def envoltura(*a, **kw):
        if "usuario" not in session:
            evento("ACCESO_SIN_SESION", "BAJA")
            if request.path.startswith("/api/"):
                return jsonify(error="no autenticado"), 401
            return redirect(url_for("login"))
        return f(*a, **kw)
    return envoltura


@app.route("/")
def inicio():
    return redirect(url_for("panel") if "usuario" in session else url_for("login"))


# ---------------------------------------------------------------- 1) SQLi corregido
def cuenta_bloqueada(usuario):
    desde = time.time() - VENTANA_SEG
    n = db().execute(
        "SELECT COUNT(*) FROM intentos_login WHERE usuario = ? AND fecha > ?", (usuario, desde)
    ).fetchone()[0]
    return n >= MAX_INTENTOS


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "")[:50]
        password = request.form.get("password", "")[:128]
        revisar_entrada("usuario", usuario)

        if cuenta_bloqueada(usuario):
            evento("CUENTA_BLOQUEADA", "ALTA", objetivo=usuario)
            return render_template("login.html", error="Cuenta bloqueada temporalmente. Intenta en 15 minutos."), 429

        con = db()
        # SEGURO: consulta parametrizada; el valor nunca forma parte del codigo SQL
        fila = con.execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
        if fila and check_password_hash(fila["password_hash"], password):
            con.execute("DELETE FROM intentos_login WHERE usuario = ?", (usuario,))
            con.commit()
            session.clear()  # evita fijacion de sesion
            session["usuario"] = fila["usuario"]
            session["rol"] = fila["rol"]
            session["paciente_id"] = fila["paciente_id"]
            evento("LOGIN_OK", "INFO")
            return redirect(url_for("panel"))

        con.execute("INSERT INTO intentos_login VALUES (?,?,?)", (usuario, request.remote_addr, time.time()))
        con.commit()
        evento("LOGIN_FALLIDO", "MEDIA", objetivo=usuario)
        error = "Usuario o contrasena incorrectos"  # mensaje generico
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    evento("LOGOUT", "INFO")
    session.clear()
    return redirect(url_for("login"))


@app.route("/panel")
@requiere_sesion
def panel():
    return render_template("panel.html")


@app.route("/medicos")
def medicos():
    q = request.args.get("q", "")[:60]
    revisar_entrada("q", q)
    # SEGURO: parametro enlazado, incluso dentro de LIKE
    filas = db().execute(
        "SELECT nombre, especialidad FROM medicos WHERE especialidad LIKE ?", (f"%{q}%",)
    ).fetchall()
    return render_template("medicos.html", q=q, filas=filas, error=None)


# ---------------------------------------------------------------- 2) XSS corregido
@app.route("/mensajes", methods=["GET", "POST"])
@requiere_sesion
def mensajes():
    con = db()
    if request.method == "POST":
        contenido = request.form.get("contenido", "").strip()[:500]
        revisar_entrada("contenido", contenido)
        if contenido:
            con.execute(
                "INSERT INTO mensajes (autor, contenido) VALUES (?, ?)", (session["usuario"], contenido)
            )
            con.commit()
    filas = con.execute("SELECT * FROM mensajes ORDER BY id DESC").fetchall()
    # SEGURO: la plantilla ya no usa |safe; Jinja convierte < > " ' & en entidades
    return render_template("mensajes.html", filas=filas)


# ---------------------------------------------------------------- 3) IDOR/BOLA corregido
def puede_ver_paciente(pid):
    """Regla de autorizacion: personal clinico ve todo; un paciente solo lo suyo."""
    if session.get("rol") in ("admin", "medico"):
        return True
    return session.get("paciente_id") == pid


def obtener_paciente_autorizado(pid):
    if not puede_ver_paciente(pid):
        evento("ACCESO_DENEGADO_IDOR", "ALTA", recurso=f"paciente:{pid}",
               propio=session.get("paciente_id"))
        abort(403)
    p = db().execute("SELECT * FROM pacientes WHERE id = ?", (pid,)).fetchone()
    if not p:
        abort(404)
    evento("ACCESO_EXPEDIENTE", "INFO", recurso=f"paciente:{pid}")
    return p


@app.route("/expediente/<int:pid>")
@requiere_sesion
def expediente(pid):
    return render_template("expediente.html", p=obtener_paciente_autorizado(pid))


@app.route("/api/pacientes/<int:pid>")
@requiere_sesion
def api_paciente(pid):
    if not puede_ver_paciente(pid):
        evento("ACCESO_DENEGADO_IDOR", "ALTA", recurso=f"paciente:{pid}",
               propio=session.get("paciente_id"))
        return jsonify(error="prohibido"), 403
    p = db().execute("SELECT * FROM pacientes WHERE id = ?", (pid,)).fetchone()
    if not p:
        return jsonify(error="no encontrado"), 404
    evento("ACCESO_EXPEDIENTE", "INFO", recurso=f"paciente:{pid}")
    return jsonify(dict(p))


if __name__ == "__main__":
    # Servidor WSGI de produccion (waitress) en lugar del servidor de desarrollo de Flask
    from waitress import serve
    print("App segura en http://127.0.0.1:5001")
    serve(app, host="127.0.0.1", port=5001)
