# Proyecto final de Ciberseguridad – Clínica Alameda Norte

Seguridad de aplicaciones, implementación de controles y respuesta a incidentes.
Universidad Tecmilenio · Ciberseguridad · Equipo: Gerardo Arturo Lozano Galván, Aaron Navarro Díaz, Ángel Aldahir Hernández Rodríguez.

> **Solo laboratorio.** Todo usa datos ficticios y corre en `127.0.0.1`. La app vulnerable tiene fallas
> intencionales: no la expongan a ninguna red. Las contraseñas de abajo son de prueba y solo existen en la base local.

## Estructura

```
app_vulnerable/        Portal de pacientes con SQLi, XSS e IDOR/BOLA (puerto 5000)
app_segura/            Misma app corregida + registro de seguridad (puerto 5001)
pruebas/               Scripts de pruebas manuales, generación de eventos y análisis de logs
zap/                   Escaneo automatizado con OWASP ZAP y reportes (HTML/JSON/resumen)
monitoreo/             Parte B: Snort, monitor de ransomware, respaldos cifrados, contención,
                       correlador (mini-SIEM) y simulacro
evidencias/            Capturas usadas en el informe
docs/                  Informe técnico y presentación
```

## Parte A (Windows, macOS o Linux)

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows   |   source .venv/bin/activate  (Linux/macOS)
pip install -r requirements.txt

python app_vulnerable/init_db.py
python app_segura/init_db.py
python app_vulnerable/app.py      # terminal 1 -> http://127.0.0.1:5000
python app_segura/app.py          # terminal 2 -> http://127.0.0.1:5001

python pruebas/verificar_endpoints.py http://127.0.0.1:5000
python pruebas/probar_vulnerabilidades.py http://127.0.0.1:5000   # todo VULNERABLE
python pruebas/probar_vulnerabilidades.py http://127.0.0.1:5001   # todo PROTEGIDO
python pruebas/generar_eventos.py http://127.0.0.1:5001
python pruebas/analizar_logs.py app_segura/logs/seguridad.log
```

Usuarios de prueba (ficticios): `ana.torres / Paciente1#Lab` (paciente 1), `luis.garza / Paciente2#Lab` (paciente 2),
`dra.ruiz / Medico#Lab2026` (médico), `admin / Admin#Lab2026`.

### OWASP ZAP
1. Instalar ZAP 2.16 (requiere Java 17+) y abrirlo, o en modo daemon:
   `zap.bat -daemon -port 8090 -config api.disablekey=true` (Windows) / `./zap.sh ...` (Linux).
2. `pip install zaproxy`
3. `python zap/escaneo_zap.py http://127.0.0.1:5000 vulnerable` y `... 5001 segura`
4. Reportes en `zap/reportes/`. En la interfaz gráfica: *Automated Scan* → URL → *Attack* da el mismo resultado.

## Parte B (Ubuntu; p. ej. la VM de VirtualBox del avance)

```bash
sudo apt install snort nmap python3-cryptography python3-requests
cd monitoreo
sudo python3 simulacro.py preparar     # laboratorio, respaldo cifrado, Snort en segundo plano
sudo python3 simulacro.py ataque       # actividad maliciosa desde 127.0.0.66
sudo python3 simulacro.py ransomware   # monitor + contención automática + simulador
sudo python3 simulacro.py recuperar    # verificación, restauración y liberación
sudo python3 simulacro.py reporte      # correlador -> reportes/tablero_incidente.html
```
La app segura debe estar corriendo en el puerto 5001. En la VM, cambiar `-i lo` por la interfaz real si se ataca desde otra máquina.

El simulador de ransomware (`monitoreo/simulador/ransomware_simulado.py`) solo opera sobre la carpeta de
laboratorio con archivos ficticios, no se propaga ni usa red, y se niega a correr fuera de ese entorno.

## Archivos que no se suben
`.gitignore` excluye bases de datos, logs, respaldos y llaves (`*.key`). No hay secretos en el código:
la app segura toma `CLINICA_SECRET_KEY` de una variable de entorno o genera una al azar.
