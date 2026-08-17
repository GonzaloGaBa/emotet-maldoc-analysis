# 🛡️ Informe de Investigación SOC: Análisis Estático y Dinámico de Malware Emotet

![Categoría](https://img.shields.io/badge/Categoría-Análisis%20de%20Amenazas-blue)
![Plataforma](https://img.shields.io/badge/Plataforma-ANY.RUN%20%7C%20VirusTotal-orange)
![Herramientas](https://img.shields.io/badge/Herramientas-Linux%20Terminal%20%7C%20Base64-green)
![Objetivo](https://img.shields.io/badge/Amenaza-Emotet%20%28Maldoc%29-red)

---

## 📋 Resumen Ejecutivo

El presente laboratorio simula una investigación completa llevada a cabo por un **Analista de Seguridad SOC Nivel 1** sobre un archivo sospechoso recibido (`Data-5544-J5823545.doc`). A través de técnicas de **Análisis Estático** utilizando la plataforma de inteligencia OSINT VirusTotal y **Análisis Dinámico** en el entorno interactivo de sandbox ANY.RUN, se confirmó que la muestra corresponde a un documento malicioso de Microsoft Word (*Maldoc*) utilizado como vector de entrega para el malware de la familia **Emotet**.

A lo largo de la investigación se logró reconstruir el árbol de procesos, aislar la ejecución de scripts ofuscados en PowerShell, aplicar ingeniería inversa básica desde la terminal de Linux para decodificar las cargas útiles en Base64/UTF-16LE, y extraer los Indicadores de Compromiso (IoC) de red para su posterior bloqueo en la infraestructura defensiva.

### 🔑 Métricas Clave de la Investigación
* **Tipo de Archivo:** Documento de Microsoft Word (`.doc`) con macros VBA incrustadas.
* **Hash SHA-256:** `05383088d0d46a5b5f4de852703601a6c39f04844ab63a1850197fcb011f3c81`
* **Familia de Malware:** Trojan / Downloader / Dropper (Familia Emotet).
* **Vector de Ataque:** Phishing mediante adjunto malicioso en correo electrónico.

---

## 🔬 Metodología y Herramientas Utilizadas

1. **Inteligencia de Amenazas y Triaje Estático:** VirusTotal (Evaluación de reputación, firmas AV e identificación de etiquetas).
2. **Análisis Comportamental Dinámico:** ANY.RUN (Sandbox interactivo para la observación de procesos y peticiones de red).
3. **Ingeniería Inversa y Desofuscación:** Terminal de Linux (`bash`, `grep`, `base64`, `tr`, `iconv`).
4. **Respuesta a Incidentes y Mitigación:** Mapeo de IoCs y definición de controles defensivos a nivel de Host y Red.

---

## 🎯 Flujo de Trabajo e Investigación Paso a Paso

### Fase 1: Triaje Estático e Inteligencia de Amenazas (VirusTotal)

El análisis comenzó verificando la reputación global del artefacto mediante su hash SHA-256 en VirusTotal. Esto permite obtener contexto inicial sin necesidad de exponer información sensible ni ejecutar el archivo en la red corporativa.

* **Resultado de Detección:** Un total de **48 de 61 motores de seguridad** clasificaron el archivo como malicioso.
* **Etiquetas y Firmas:** El archivo fue identificado bajo clasificaciones como `Trojan.w97m/maldade`, `Downloader/VBA.Generic` y etiquetas clave que confirman la presencia de macros autoejecutables (`auto-open`, `macros`, `downloader`).

![Detección en VirusTotal](images/01-virustotal-detection.png)

> **Observación Técnica:** Aunque la detección por firmas confirma la peligrosidad de la muestra, es imprescindible realizar análisis dinámico para determinar qué comandos específicos ejecuta y a qué infraestructura externa intenta conectarse.

---

### Fase 2: Análisis Dinámico y Árbol de Procesos (ANY.RUN)

Para observar el comportamiento en tiempo de ejecución, la muestra fue detonada dentro de la sandbox interactiva ANY.RUN en un entorno controlado con Windows.

* **Cadena de Ejecución:** `WINWORD.EXE` -> `powershell.exe`
* **Comportamiento Detectado:** Al abrirse el documento de Word, la macro integrada se ejecutó automáticamente y lanzó una instancia oculta de Windows PowerShell utilizando técnicas de *Living off the Land* (LotL).
* **Ofuscación de Comandos:** PowerShell fue invocado con parámetros de evasión (`-nop -e`) seguidos de una extensa cadena codificada en Base64 para ocultar la verdadera intención del código.

![Árbol de Procesos en ANY.RUN](images/02-anyrun-process-tree.png)

---

### Fase 3: Desofuscación del Payload en la Terminal de Linux

Con el fin de revelar la lógica real del ataque, se extrajo la línea de comandos de PowerShell desde la sandbox y se procesó en la terminal de Linux. Dado que Windows codifica las cadenas de PowerShell en formato **UTF-16LE**, se aplicó un pipeline de comandos para decodificar correctamente la carga útil.

#### Pipeline de Comandos Ejecutado en Linux:

    # Extracción, decodificación Base64 y conversión de codificación a UTF-8
    cat texto.txt | grep -oP '(?<=-e |-encodedcommand )[A-Za-z0-9+/=]+' | tr -d '\r\n' | base64 -d 2>/dev/null | iconv -f UTF-16LE -t UTF-8 > texto_decodificado.txt

    # Inspección del código fuente revelado
    cat texto_decodificado.txt

#### Resultado de la Desofuscación:
El código resultante reveló una rutina orientada a iterar a través de múltiples dominios vulnerados mediante el objeto `Net.WebClient` para descargar el ejecutable secundario malicioso e intentarlo almacenar en el directorio de perfil del usuario.

![Desofuscación en la Terminal](images/03-terminal-base64-decode.png)

---

### Fase 4: Análisis de Red e Infraestructura C2

El análisis de la telemetría de red recopilada por la sandbox confirmó intentos de conexión saliente a través de peticiones HTTP GET iniciadas por el proceso hijo `powershell.exe`.

* **Endpoints de C2 e Infraestructura Identificada:**
  * `http://agavea[.]com[.]br/font/tMfyxzMEnQ/`
  * `http://news-week[.]ru/2018/wvq6nzd_kywgcjzgi-273/`
  * `http://ab[.]fitzio[.]com/cgi-bin/opiFtEAsf/`
  * `http://palmbeachresortcebu[.]com/wp-content/uploads/t9smfqj3_blm4xo-69526194/`

![Peticiones de Red HTTP](images/04-threat-intelligence-emotet.png)

---

## 📊 Matriz de Indicadores de Compromiso (IoCs)

| Tipo de Artefacto | Indicador / Valor | Descripción / Rol en el Ataque |
| :--- | :--- | :--- |
| **Hash SHA-256** | `05383088d0d46a5b5f4de852703601a6c39f04844ab63a1850197fcb011f3c81` | Muestra original del documento Word |
| **Hash MD5** | `771825E462ADP9ECAEBA5A901078609E` | Identificador MD5 del archivo malicioso |
| **Proceso Padre** | `WINWORD.EXE` | Aplicación de Word ejecutando macros |
| **Proceso Hijo** | `powershell.exe` | Intérprete ejecutando la carga útil |
| **Dominio C2** | `agavea[.]com[.]br` | Servidor externo de descarga de payload |
| **Dominio C2** | `ab[.]fitzio[.]com` | Servidor secundario de respaldo C2 |
| **Dominio C2** | `news-week[.]ru` | Servidor secundario de respaldo C2 |

---

## 🛡️ Recomendaciones y Medidas de Mitigación

### 1. Controles en el Endpoint (Host)
* **Políticas de Grupo (GPO):** Deshabilitar la ejecución de macros VBA en documentos de Microsoft Office provenientes de fuentes externas o no confiables.
* **Auditoría de PowerShell:** Habilitar el registro detallado de bloques de código (*Script Block Logging* - Event ID 4104) y el registro de transcripciones de PowerShell para auditar ejecuciones ofuscadas.
* **Reglas EDR/SIEM:** Crear reglas de detección para identificar anomalías en relaciones padre-hijo, como `WINWORD.EXE` o `EXCEL.EXE` generando procesos de `powershell.exe` o `cmd.exe`.

### 2. Controles de Red
* **Filtrado Web y Proxy:** Bloquear de inmediato el acceso a los dominios e IPs identificados en la lista de IoCs a nivel de Firewall perimetral y Proxy.
* **Inspección SSL/TLS:** Implementar inspección de tráfico cifrado para detectar descargas de binarios no autorizados originadas por scripts de PowerShell.
