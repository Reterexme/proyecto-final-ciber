"""
Correlador de eventos (mini-SIEM) de la Clinica Alameda Norte.

Une en una sola linea de tiempo:
  - Alertas de red de Snort              (logs/snort/alert)
  - Eventos de seguridad de la app web   (../app_segura/logs/seguridad.log)
  - Alertas del monitor de ransomware    (logs/alertas_ransomware.log)
  - Acciones de respuesta y respaldo     (logs/respuesta.log)

Para cada evento asigna tecnica MITRE ATT&CK, etapa del ataque y un puntaje de
importancia (1-10). Si un mismo origen avanza por 3 o mas etapas, declara un
INCIDENTE y calcula tiempos de deteccion, contencion y recuperacion.

Uso: python3 correlador.py      -> resumen en consola + reportes/tablero_incidente.html
"""
import html
import json
import os
import re
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(BASE)
FUENTES = {
    "snort": os.path.join(BASE, "logs", "snort", "alert"),
    "app": os.path.join(RAIZ, "app_segura", "logs", "seguridad.log"),
    "ransomware": os.path.join(BASE, "logs", "alertas_ransomware.log"),
    "respuesta": os.path.join(BASE, "logs", "respuesta.log"),
}
# Inventario de activos: que cuenta usa cada equipo (permite ligar eventos de host con IP)
INVENTARIO = {"recepcion01": "127.0.0.66"}

# (patron, tecnica MITRE, etapa, puntaje)
CATALOGO = [
    (r"Escaneo de puertos", "T1046 Network Service Discovery", "1 Reconocimiento", 3),
    (r"\.env", "T1595 Active Scanning", "1 Reconocimiento", 3),
    (r"SMB", "T1021.002 SMB/Windows Admin Shares", "4 Movimiento lateral", 7),
    (r"SQL Injection|SQLI", "T1190 Exploit Public-Facing Application", "2 Acceso inicial", 6),
    (r"XSS", "T1190 Exploit Public-Facing Application", "2 Acceso inicial", 5),
    (r"Enumeracion|IDOR", "T1190 Exploit Public-Facing Application", "2 Acceso inicial", 6),
    (r"fuerza bruta|LOGIN_FALLIDO|CUENTA_BLOQUEADA", "T1110 Brute Force", "3 Credenciales", 6),
    (r"POSIBLE_RANSOMWARE", "T1486 Data Encrypted for Impact", "5 Impacto", 10),
]


def clasificar(texto):
    for patron, mitre, etapa, puntos in CATALOGO:
        if re.search(patron, texto, re.I):
            return mitre, etapa, puntos
    return "-", "-", 1


def leer():
    eventos = []
    anio = datetime.now().year
    if os.path.exists(FUENTES["snort"]):
        for l in open(FUENTES["snort"], errors="ignore"):
            m = re.match(r"(\d\d/\d\d-\d\d:\d\d:\d\d)\.\d+\s+\[\*\*\] \[[\d:]+\] (.*?) \[\*\*\].*\{(\w+)\} ([\d.]+):?\d* -> ([\d.]+):?(\d*)", l)
            if m:
                f = datetime.strptime(f"{anio}/{m.group(1)}", "%Y/%m/%d-%H:%M:%S")
                eventos.append({"fecha": f, "fuente": "Snort (red)", "ip": m.group(4), "evento": m.group(2),
                                "destino": f"{m.group(5)}:{m.group(6)}"})
    if os.path.exists(FUENTES["app"]):
        for l in open(FUENTES["app"], encoding="utf-8"):
            e = json.loads(l)
            if e["severidad"] in ("ALTA", "MEDIA"):
                eventos.append({"fecha": datetime.fromisoformat(e["fecha"]), "fuente": "App web (log)", "ip": e["ip"],
                                "evento": f"{e['evento']} {e.get('objetivo', '') or e.get('recurso', '')}".strip(),
                                "destino": e["ruta"]})
    if os.path.exists(FUENTES["ransomware"]):
        for l in open(FUENTES["ransomware"], encoding="utf-8"):
            e = json.loads(l)
            eventos.append({"fecha": datetime.fromisoformat(e["fecha"]), "fuente": "Monitor archivos",
                            "ip": INVENTARIO["recepcion01"], "evento": f"POSIBLE_RANSOMWARE {e['regla']}: {e['detalle']}",
                            "destino": "servidor_archivos"})
    for e in eventos:
        e["mitre"], e["etapa"], e["puntaje"] = clasificar(e["evento"])
    acciones = []
    if os.path.exists(FUENTES["respuesta"]):
        for l in open(FUENTES["respuesta"], encoding="utf-8"):
            a = json.loads(l)
            a["fecha"] = datetime.fromisoformat(a["fecha"])
            acciones.append(a)
    return sorted(eventos, key=lambda e: e["fecha"]), sorted(acciones, key=lambda a: a["fecha"])


def correlacionar(eventos, acciones):
    por_ip = {}
    for e in eventos:
        por_ip.setdefault(e["ip"], []).append(e)
    incidentes = []
    for ip, evs in por_ip.items():
        etapas = sorted({e["etapa"] for e in evs if e["etapa"] != "-"})
        if len(etapas) >= 3:
            primero = evs[0]["fecha"]
            rans = [e["fecha"] for e in evs if "RANSOMWARE" in e["evento"]]
            inicio = next((a["fecha"] for a in acciones if a["accion"] == "SIMULACRO_INYECCION_RANSOMWARE"), None)
            cont = next((a["fecha"] for a in acciones if a["accion"] == "CUENTA_BLOQUEADA_Y_PROCESOS_TERMINADOS"), None)
            rest = next((a["fecha"] for a in acciones if a["accion"] == "RESTAURACION"), None)
            incidentes.append({
                "ip": ip, "etapas": etapas, "eventos": len(evs), "puntaje": sum(e["puntaje"] for e in evs),
                "severidad": "CRITICA" if any("5 Impacto" == x for x in etapas) else "ALTA",
                "primero": primero, "ultimo": evs[-1]["fecha"],
                "deteccion": (rans[0] - inicio).total_seconds() if rans and inicio else None,
                "contencion": (cont - rans[0]).total_seconds() if rans and cont else None,
                "recuperacion": (rest - rans[0]).total_seconds() if rans and rest else None,
            })
    return incidentes


def consola(eventos, acciones, incidentes):
    print(f"Eventos correlacionados: {len(eventos)}   Acciones de respuesta: {len(acciones)}\n")
    print("LINEA DE TIEMPO (eventos agrupados: primera hora, repeticiones, puntaje, fuente, tecnica)")
    grupos = {}
    for e in eventos:
        g = grupos.setdefault((e["fuente"], e["ip"], e["evento"]), {"primero": e["fecha"], "n": 0, "e": e})
        g["n"] += 1
    filas = [(g["primero"], f"{g['n']:4d}x  {g['e']['puntaje']:2d}  {k[0]:17s} {k[1]:11s} {g['e']['mitre'].split()[0]:10s} {k[2][:58]}")
             for k, g in grupos.items()]
    filas += [(a["fecha"], f"{'':5s}  --  {'RESPUESTA':17s} {'':11s} {'':10s} {a['accion']}") for a in acciones]
    for f, texto in sorted(filas):
        print(f"  {f:%H:%M:%S.%f}"[:14] + "  " + texto)
    for i in incidentes:
        print(f"\nINCIDENTE {i['severidad']}  origen {i['ip']}  puntaje {i['puntaje']}  eventos {i['eventos']}")
        print(f"  Etapas observadas: {', '.join(i['etapas'])}")
        if i["deteccion"] is not None:
            print(f"  Tiempo de deteccion del cifrado (desde la inyeccion): {i['deteccion']:.2f} s")
        if i["contencion"] is not None:
            print(f"  Tiempo de contencion (desde la primera alerta):       {i['contencion']:.2f} s")
        if i["recuperacion"] is not None:
            print(f"  Tiempo hasta la recuperacion verificada:              {i['recuperacion']:.2f} s")


def tablero(eventos, acciones, incidentes):
    os.makedirs(os.path.join(BASE, "reportes"), exist_ok=True)
    ruta = os.path.join(BASE, "reportes", "tablero_incidente.html")
    grupos = {}
    for e in eventos:
        g = grupos.setdefault((e["fuente"], e["ip"], e["evento"]), {"primero": e["fecha"], "n": 0, "e": e})
        g["n"] += 1
    filas = "".join(
        f"<tr class='p{min(g['e']['puntaje'] // 3, 3)}'><td>{g['primero']:%H:%M:%S}</td><td>{g['n']}</td><td>{html.escape(k[0])}</td>"
        f"<td>{k[1]}</td><td>{html.escape(k[2][:90])}</td><td>{g['e']['mitre']}</td><td>{g['e']['etapa']}</td><td>{g['e']['puntaje']}</td></tr>"
        for k, g in sorted(grupos.items(), key=lambda x: x[1]["primero"]))
    acc = "".join(f"<tr><td>{a['fecha']:%H:%M:%S}</td><td>{a['fuente']}</td><td>{a['accion']}</td>"
                  f"<td>{html.escape(json.dumps({k: v for k, v in a.items() if k not in ('fecha', 'fuente', 'accion')}, ensure_ascii=False))}</td></tr>"
                  for a in acciones)
    inc = ""
    for i in incidentes:
        t = lambda v: "-" if v is None else f"{v:.0f} s"
        inc += (f"<div class='inc'><b>INCIDENTE {i['severidad']}</b> &middot; origen {i['ip']} &middot; puntaje {i['puntaje']} &middot; "
                f"{i['eventos']} eventos<br>Etapas: {', '.join(i['etapas'])}<br>"
                f"Deteccion: {t(i['deteccion'])} &middot; Contencion: {t(i['contencion'])} &middot; Recuperacion: {t(i['recuperacion'])}</div>")
    doc = f"""<!doctype html><html lang="es"><meta charset="utf-8"><title>Tablero de incidente</title>
<style>body{{font-family:Arial;margin:24px;color:#222}}h1{{font-size:20px}}table{{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:22px}}
td,th{{border:1px solid #ccc;padding:5px;text-align:left}}th{{background:#1f4e79;color:#fff}}.p3{{background:#f8d7da}}.p2{{background:#fff3cd}}
.inc{{border-left:6px solid #b00020;background:#fdecea;padding:10px;margin:10px 0}}</style>
<h1>Clinica Alameda Norte &middot; Tablero de correlacion de eventos</h1>
<p>Generado: {datetime.now():%Y-%m-%d %H:%M:%S} &middot; Fuentes: Snort, registro de la app web, monitor de archivos, acciones de respuesta</p>
{inc}<h2>Linea de tiempo</h2><table><tr><th>Hora</th><th>Veces</th><th>Fuente</th><th>IP</th><th>Evento</th><th>MITRE ATT&CK</th><th>Etapa</th><th>Pts</th></tr>{filas}</table>
<h2>Acciones de respuesta</h2><table><tr><th>Hora</th><th>Fuente</th><th>Accion</th><th>Detalle</th></tr>{acc}</table></html>"""
    open(ruta, "w", encoding="utf-8").write(doc)
    print(f"\nTablero: {ruta}")


if __name__ == "__main__":
    ev, ac = leer()
    inc = correlacionar(ev, ac)
    consola(ev, ac, inc)
    tablero(ev, ac, inc)
