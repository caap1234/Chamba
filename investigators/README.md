# Incident Response & Abuse Investigation Toolkit

Suite integral de scripts forenses y de respuesta a incidentes de abuso para servidores **cPanel / WHM**, **DirectAdmin**, **Linux Genérico** y **Windows Server**.

Todos los scripts están desarrollados en Python estándar sin dependencias de terceros para ejecutarse de forma inmediata en cualquier servidor, y todos generan una sección final estructurada con **líneas de log crudas completas (snippets)** listas para copiar y pegar como evidencia en tickets del sistema **IRIS**.

---

## 🛠️ Índice de Herramientas

| # | Herramienta | Plataformas | Enfoque Principal |
|---|---|---|---|
| **01** | [`01_abuse_mail_investigator.py`](#01-abuse-mail-investigator) | cPanel, DirectAdmin | Spam, Exim, Dovecot, scripts PHP (`cwd`), Webmail y `X-Forwarded-For`. |
| **02** | [`02_web_access_investigator.py`](#02-web-access-investigator) | Apache, Nginx, cPanel, DirectAdmin | Peticiones a webshells, IPs atacantes, métodos POST, códigos HTTP. |
| **03** | [`03_malware_file_investigator.py`](#03-malware-file-investigator) | Linux, cPanel, DirectAdmin | Archivos recientes, hashes MD5/SHA256, permisos 777, crontab y persistencia. |
| **04** | [`04_account_access_investigator.py`](#04-account-access-investigator) | cPanel, WHM, DirectAdmin, SSH | Correlación `login_log`, `session_log`, `access_log` y SSH (SSO, `possessed`, `path=form`, API, `root`/reseller, XFF). |
| **05** | [`05_abuse_evidence_collector.py`](#05-abuse-evidence-collector) | Linux, Windows Server | Recolector forense técnico y expediente listo para IRIS con metadatos y hashes. |
| **06** | [`06_dns_domain_investigator.py`](#06-dns-domain-investigator) | Multiplataforma | Resolución DNS, MX, SPF, DMARC, hosting local vs externo, detección de CDN. |
| **07** | [`07_suspicious_activity_correlator.py`](#07-suspicious-activity-correlator) | cPanel, DirectAdmin, Linux | Timeline cronológico cruzando IP, Web, Exim, Archivos y SSH en una sola ventana. |
| **08** | [`08_windows_server_investigator.py`](#08-windows-server-investigator) | Windows Server (y análisis offline en Linux) | Logs IIS W3C, Eventos Windows 4624/4625, RDP, Tareas programadas y SMTP. |
| **09** | [`09_service_health_check.py`](#09-service-health-check) | cPanel, DirectAdmin, Linux, Windows | Procesos, miners, puertos, conexiones directas al puerto 25, inodos y salud. |
| **10** | [`10_dns_subdomain_changes_investigator.py`](#10-dns-subdomain-changes-investigator) | cPanel, WHM, DirectAdmin | Cambios DNS confirmados vs consultas/redirecciones, orden cronológico, subdominios, XFF y `.lastlogin`. |

---

## 🚀 Menú Interactivo Global

Todos los scripts son compatibles tanto con **Python 3** como con **Python 2.7.5** (CentOS 7 / CloudLinux 7).

### Ejecución directa en cualquier servidor (sin clonar el repositorio)

Puedes usar el lanzador universal en Bash (detecta automáticamente si el servidor usa `python3` o `python`):

```bash
# Menú interactivo global:
bash <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/run.sh)

# O pasando argumentos a una herramienta directamente:
bash <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/run.sh) 01 --server cpanel --email cajatapachula@cristasur.com.mx
```

O invocando directamente el intérprete de Python:

```bash
# En servidores con Python 3:
python3 <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/run_investigator.py)

# En servidores antiguos con Python 2.7.5 (CentOS 7 / CloudLinux 7 donde no existe python3):
python <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/run_investigator.py)

# O de forma universal automática en una sola línea:
$(command -v python3 || command -v python) <(wget -qO- https://raw.githubusercontent.com/caap1234/Chamba/main/investigators/run_investigator.py)
```

---

## 📖 Documentación y Ejemplos de Uso

### 01. Abuse Mail Investigator
Analiza envíos salientes en Exim, Dovecot y Webmail. Si el remitente envió vía Webmail (`127.0.0.1`), busca en los logs de acceso de cPanel / DirectAdmin para extraer la IP real de la cabecera `X-Forwarded-For`.

```bash
# Modo general en cPanel (últimos 3 días, top 25)
python3 01_abuse_mail_investigator.py --server cpanel --days 3 --top 25

# Modo general en DirectAdmin
python3 01_abuse_mail_investigator.py --server directadmin --days 2

# Investigar una cuenta de correo específica
python3 01_abuse_mail_investigator.py --email ventas@empresa.com --days 5

# Investigar todo un dominio
python3 01_abuse_mail_investigator.py --domain empresa.com --days 7

# Guardar reporte en archivo
python3 01_abuse_mail_investigator.py --email spammer@empresa.com --output reporte_spam.txt
```

---

### 02. Web Access Investigator
Analiza domlogs de Apache/Nginx para investigar ataques web, inyecciones y webshells.

```bash
# Investigar accesos a un archivo sospechoso en un dominio
python3 02_web_access_investigator.py --server cpanel --domain cliente.com --file wso.php

# Filtrar solo peticiones POST a un dominio
python3 02_web_access_investigator.py --domain cliente.com --post-only

# Analizar actividad web 60 minutos antes y después de una hora de infección
python3 02_web_access_investigator.py --domain cliente.com --time "2026-11-02 14:30:00" --window-minutes 60

# Filtrar por IP atacante
python3 02_web_access_investigator.py --ip 185.220.101.5
```

---

### 03. Malware & File Investigator
Inspecciona directorios en búsqueda de archivos modificados recientemente, webshells con firmas maliciosas (`eval`, `base64`, `passthru`), permisos 777 y persistencia en cron y SSH.

```bash
# Auditar la cuenta de un usuario de cPanel (últimas 48 horas)
python3 03_malware_file_investigator.py --server cpanel --user cliente1 --hours 48

# Auditar una ruta específica buscando modificaciones de los últimos 7 días
python3 03_malware_file_investigator.py --path /home/cliente1/public_html --days 7

# Escaneo profundo de contenido en todos los archivos PHP
python3 03_malware_file_investigator.py --path /home/cliente1/public_html --deep-scan
```

---

### 04. Account Access Investigator
Audita accesos e inicios de sesión a paneles administrativos (cPanel, WHM, DirectAdmin) y accesos SSH.

```bash
# Auditar accesos a la cuenta de un cliente en cPanel
python3 04_account_access_investigator.py --server cpanel --user cliente1 --days 7

# Auditar accesos desde una IP sospechosa en DirectAdmin
python3 04_account_access_investigator.py --server directadmin --ip 198.51.100.25

# Auditar accesos de root a SSH y paneles
python3 04_account_access_investigator.py --user root --days 3
```

---

### 05. Abuse Evidence Collector
Genera un expediente técnico consolidado de evidencia listo para pegar directamente en IRIS.

```bash
# Crear expediente para caso de malware con archivos y domlog
python3 05_abuse_evidence_collector.py --case-id IRIS-9821 --domain cliente.com --abuse-type malware \
    --files /home/cliente/public_html/wso.php,/home/cliente/public_html/shell.php \
    --log-files /etc/apache2/logs/domlogs/cliente.com --grep wso.php

# Crear expediente de caso de spam con IP y exim mainlog
python3 05_abuse_evidence_collector.py --case-id INC-4412 --abuse-type spam --ip 198.51.100.2 \
    --log-files /var/log/exim_mainlog --grep 198.51.100.2
```

---

### 06. DNS & Domain Investigator
Audita registros DNS, MX, políticas SPF y DMARC, proveedor de hosting y comprueba si el dominio apunta al servidor actual o es externo.

```bash
# Auditoría básica de un dominio
python3 06_dns_domain_investigator.py --domain cliente.com

# Comparar resolución entre múltiples resolvers (Google y Cloudflare)
python3 06_dns_domain_investigator.py --domain cliente.com --resolvers 8.8.8.8,1.1.1.1
```

---

### 07. Suspicious Activity Correlator
Cruza eventos de múltiples fuentes en una sola línea de tiempo (timeline cronológico): Web, Exim, Dovecot, Panel y cambios de archivos.

```bash
# Correlacionar actividad de una IP sospechosa en las últimas 24 horas
python3 07_suspicious_activity_correlator.py --server cpanel --ip 198.51.100.2 --hours 24

# Correlacionar por usuario y dominio alrededor de una hora específica
python3 07_suspicious_activity_correlator.py --server cpanel --user cliente1 --domain cliente.com \
    --time "2026-11-02 15:30:00" --window-minutes 90
```

---

### 08. Windows Server Investigator
Auditoría de entornos Windows Server para servidores IIS, RDP, Eventos de seguridad y SMTP.

```powershell
# Ejecución directa en Windows Server
python 08_windows_server_investigator.py --days 3

# Filtrar por IP en IIS
python 08_windows_server_investigator.py --ip 198.51.100.5 --days 7

# Ejecución offline en Linux analizando logs IIS exportados
python3 08_windows_server_investigator.py --mode offline --iis-dir /var/log/exported_iis/
```

---

### 09. Service Health & Exposure Check
Verifica salud operativa y señales que puedan estar afectando la investigación forense o indicando un ataque masivo.

```bash
# Verificación general en cPanel
python3 09_service_health_check.py --server cpanel

# Verificación general en DirectAdmin
python3 09_service_health_check.py --server directadmin

# Detección de procesos de cripto-minería y conexiones salientes al puerto 25
python3 09_service_health_check.py --check-miners
```

---

### 10. DNS & Subdomain Changes Investigator
Audita modificaciones en registros de zonas DNS (`ZoneEdit::add_zone_record`, `edit_zone_record`, `remove_zone_record`, `fetchzone_records`, `/execute/DNS/mass_edit_zone`, `/execute/DNS/parse_zone`), `SAVEZONE` en `dnsadmin_log`, creación de subdominios y dominios adicionales en logs actuales y archivados (`archive/access_log-*.gz`).
Correlaciona `access_log`, `dnsadmin_log`, `session_log`, `login_log`, `/etc/userdomains` y `/var/named/*.db`, decodifica `SAVEZONE` (comparando versiones consecutivas de zona y deduplicando réplicas de DNS Cluster), distingue `X-Forwarded-For` reportado vía proxy local vs corroborado, y extrae seriales SOA incluso sin comentario `; Serial`.
Si la modificación se realizó en fechas sin registros de logs (por rotación o expiración de retención), inspecciona `/home/usuario/.lastlogin` y el archivo de zona física `/var/named/<dominio>.db` para identificar quién accedió a la cuenta en esa fecha.

```bash
# Modo general interactivo
python3 10_dns_subdomain_changes_investigator.py

# Investigar un dominio objetivo en los últimos 30 días
python3 10_dns_subdomain_changes_investigator.py --domain misitio.com

# Investigar un usuario cPanel en una fecha específica
python3 10_dns_subdomain_changes_investigator.py --user wikumxco --date 2026-10-15

# Buscar un subdominio o registro sospechoso (ej. telsurpagos)
python3 10_dns_subdomain_changes_investigator.py --search telsurpagos

# Forzar consulta a .lastlogin y omitir IPs personalizadas
python3 10_dns_subdomain_changes_investigator.py --user cliente1 --check-lastlogin --exclude-ip 72.249.55.
```

---

## 📋 Evidencia para IRIS SOC Abuse Sync

Cada investigador estructura su reporte para registro directo en la bitácora de **IRIS SOC Abuse Sync**, separando:
- **Fuente o herramienta de investigación**
- **Título / Resumen de consulta**
- **Hallazgos principales**
- **Detalles forenses y evidencia** (en notas independientes por fuente cuando corresponde)

Las líneas de log crudas se presentan exactamente como aparecen en origen (sin numeraciones `[001]`, prefijos ni adornos), separadas de cualquier interpretación y con redacción automática de secretos, tokens, `cpsess` y `session_id`.

---

## 🛠️ Mejoras recientes de precisión forense y compatibilidad

- **Compatibilidad multi-versión**: Validado en Python 2.7, Python 3.6 y Python 3.12+ (sin advertencias de `utcnow`/`utcfromtimestamp`).
- **Logs rotados y `archive/`**: Descubrimiento uniforme de rotaciones (`.gz`, `.bz2`, `.xz`, sufijos por fecha o mes `-Dec-2026.gz`) y subdirectorios `archive/`, además de reporte explícito de errores de lectura/permisos.
- **Investigator 04**: Soporte para `IP proxy usuario` en `access_log`, correlación de `session_log`/`login_log` antes de filtrar, distinción entre `POST /login` HTTP 200 y autenticación confirmada, y `XFF` reportado vía proxy local vs corroborado.
- **Investigator 06**: Resumen de `NS`, `MX`, `TXT` (`SPF`/`DMARC`) y `SOA`, distinción `NXDOMAIN`/`NODATA`/`SERVFAIL`/`REFUSED`/`TIMEOUT`, comparación contra servidores autoritativos (`NS`), rangos CDN acotados, `--no-geo` y filtrado de `--log-files` por dominio objetivo.
- **Investigator 10**: Correlación multi-fuente (`access_log` + `dnsadmin_log` + `session_log` + `login_log` + `/etc/userdomains` + `/var/named/*.db`), decodificación y diff de `SAVEZONE`, deduplicación de DNS Cluster, soporte `/execute/DNS/parse_zone` y pre-filtro rápido para `access_log` de gran tamaño.

