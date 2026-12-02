# Primeros pasos: de la demo a su primer informe real

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · **Español** · [Français](Getting-Started-FR) · [Deutsch](Getting-Started-DE)

**Para:** quien instala la herramienta por primera vez. **Objetivo:** un informe de su propio Wazuh que usted ha
comprobado campo por campo. Calcule 10 minutos para la demo y entre 30 y 60 minutos para la conexión real.

Empiece por la demo. Muestra todas las páginas con datos sintéticos, de modo que después sabrá cómo se ve una
instalación sana antes de que entren en juego su propio Wazuh, sus certificados y sus cuentas.

## Requisitos

| Qué | Demo | Wazuh real |
|---|---|---|
| Docker con Compose | sí | sí (o Kubernetes: [Kubernetes](Kubernetes) (en inglés)) |
| Wazuh Indexer accesible en el puerto 9200 | – | sí |
| API del servidor Wazuh accesible en el puerto 55000 | – | opcional; sin ella no hay estado de agentes ni de daemons, información de reglas ni logtest |
| Un modelo con llamada a herramientas (funciones) | – (`mock`) | sí: alojado o local |
| El archivo de la CA raíz de Wazuh | – | sí, salvo que los certificados sean de confianza pública |

## Paso 1 — Iniciar la demo

```sh
git clone https://github.com/occultera/occultera.git
cd occultera
cp .env.demo .env
docker compose up -d --build
```

**Resultado esperado:** `docker compose ps` muestra `occultera` en ejecución y, al cabo de medio minuto
aproximadamente, como healthy. `curl -fsS http://127.0.0.1:8080/healthz` responde con HTTP 200.

**Si no:** `docker compose logs occultera` indica el motivo. El más habitual es un `.env` copiado de `.env.example`
al que se añadió `WDT_DEMO=true` por encima de otra línea `WDT_DEMO=`; prevalece la última línea. Use `.env.demo`
tal cual.

## Paso 2 — Iniciar sesión

Abra <http://127.0.0.1:8080> e inicie sesión con `demo-password-change-me` (el `APP_PASSWORD` de `.env.demo`).

**Resultado esperado:** el panel **Resumen**: cifras clave con líneas de tendencia, el gráfico de volumen de alertas,
la franja de tácticas ATT&CK y la cola de trabajo con un informe terminado, preguntas abiertas y recomendaciones
pendientes. La demo tiene dos fuentes con la misma historia: **Demo Wazuh** (4.x, se muestra primero) y **Demo Wazuh
5.0 (preview)** — Wazuh 5.x en modo de prueba; cambie entre ellas con los mosaicos de entorno.

**Si no:** si el inicio de sesión vuelve a la página de acceso, `COOKIE_SECURE=true` está activo sobre HTTP sin
cifrar. `.env.demo` lo pone en `false`; compruebe que no lo ha cambiado.

## Paso 3 — Lanzar una ejecución con los datos de la demo

Pulse **Ejecutar comprobación ahora** en el panel (arriba a la derecha) o en la página **Informes** del entorno, en
la barra lateral.

**Resultado esperado:** el botón muestra *Ejecutando…* y después *Hecho — abrir informe*. La demo usa el proveedor
`mock`: escribe un informe de ejemplo sin llamar a ningún modelo, así que la ejecución dura segundos y no cuesta
nada.

## Paso 4 — Leer el informe y las recomendaciones

1. Abra el informe. De arriba abajo: resumen, infraestructura, hallazgos, preguntas del asistente y, por último, la
   sección **Datos** marcada como *consultas deterministas — independientes de la IA*.
2. En el informe, responda a la pregunta de **Preguntas del asistente** y pulse **Enviar**.
3. Abra **Recomendaciones** y decida sobre un hallazgo (por ejemplo *Ruido conocido (baseline)*).
4. Abra **Base de conocimiento** y compruebe que allí están guardadas tanto su respuesta como su decisión.

Cada una de estas páginas se explica en la [User guide](User-Guide) (en inglés). Para probar un modelo real con los
mismos datos sintéticos, defina las variables `LLM_*` en `.env` y vuelva a ejecutar `docker compose up -d`.

## Paso 5 — Crear las cuentas de Wazuh de solo lectura

No use credenciales de administrador. Cree las dos cuentas con los comandos de
[docs/permissions.md](https://github.com/occultera/occultera/blob/main/docs/permissions.md) (en inglés):

| Cuenta | Dónde | Puede |
|---|---|---|
| `daily-triage` | Indexer | leer `wazuh-alerts-*` y `wazuh-states-vulnerabilities-*`; todo sobre `daily-triage-*` (sus propios datos) |
| `daily-triage` | API de Wazuh (opcional) | leer agentes, estado del manager, estado del clúster y archivos de reglas; ejecutar logtest |

**Resultado esperado:** la verificación al final del bloque del Indexer devuelve un recuento:

```sh
curl -sS --cacert root-ca.pem -u 'daily-triage:PASSWORD' "https://<indexer>:9200/wazuh-alerts-*/_count"
```

**Si no:** `401` es una contraseña incorrecta o falta el mapeo de roles. `403` es que falta un permiso sobre el
índice. En wazuh-docker y wazuh-kubernetes, los usuarios creados mediante la API REST pueden sobrescribirse cuando
`securityadmin` vuelve a cargar los archivos YAML; añádalos también allí (el documento de permisos explica cómo).

## Paso 6 — Apuntar la instalación a su Wazuh y probar las conexiones

Deje la configuración de la demo y parta del archivo de ejemplo:

```sh
cp .env.example .env
openssl rand -hex 32          # use the output as APP_SECRET
mkdir -p config/certs
cp /path/to/root-ca.pem config/certs/root-ca.pem
vi .env
```

El `.env` mínimo para un entorno está en [Installation](Installation) (en inglés, sección A2); todas las variables
están en [Configuration](Configuration) (en inglés). Después:

```sh
docker compose up -d
docker compose exec occultera python -m app.check
```

`python -m app.check` prueba el Indexer (alertas, vulnerabilidades, los índices propios de la aplicación), la API de
Wazuh, las fuentes adicionales que haya y el modelo, sin lanzar una ejecución. `--no-llm` omite la llamada al
modelo. La misma prueba es el botón **Probar conexiones** de la página **Informes** del entorno.

**Resultado esperado:** todas las comprobaciones pasan. Corrija lo que falle antes de seguir: una ejecución sobre una
conexión que funciona a medias produce un informe con puntos ciegos.

**Si no:** consulte [Troubleshooting](Troubleshooting) (en inglés). Las causas frecuentes son el archivo de la CA (la
ruta dentro del contenedor es `/app/config/certs/…`), una contraseña de la API que no cumple la política de
contraseñas de Wazuh y un contenedor que se niega a arrancar en modo de producción. La línea del log nombra la
variable.

## Paso 7 — Primera ejecución real

Pulse **Ejecutar comprobación ahora**. Sin un informe anterior, la ventana es el mínimo configurado
(`window_min_hours`); a partir de la segunda ejecución es «desde la última ejecución correcta».

**Resultado esperado:** un informe en pocos minutos. La duración depende del modelo y de `max_tool_steps`.

## Paso 8 — Revisar el informe antes de fiarse de él

| Dónde mirar | Qué debe mostrar | Si no lo muestra |
|---|---|---|
| Ventana | el periodo que esperaba | una ejecución fallida no mueve la ventana; la siguiente parte de la última ejecución correcta |
| Infraestructura | estado del indexer, disco, agentes, daemons | si los campos de agentes y daemons están vacíos, la API de Wazuh no está configurada o no tiene permiso |
| Distribución de niveles, Reglas más frecuentes | cifras que coinciden con su panel de Wazuh para el mismo periodo | compruebe `alerts_index` y la zona horaria (`TZ`) |
| Errores de recolección (puntos ciegos) | ausentes | cada entrada es una consulta que falló; la sección a la que pertenece está vacía, no «todo en orden» |
| Hallazgos | cada uno con evidencias y una etiqueta | un informe que solo enumera indicadores de estado significa que el modelo falló; el resumen lo indica |
| Llamadas a herramientas de la IA | un número mayor que cero | cero llamadas suele significar que el modelo no admite la llamada a herramientas |

Después repita lo mismo que en la demo: decida sobre un hallazgo, responda a una pregunta y encuentre ambas cosas en
la base de conocimiento. La siguiente ejecución las lee.

## Siguientes pasos

- Antes de pasar a producción: [Security checklist](Security-Checklist) (en inglés).
- Qué se envía al modelo y qué no: [Privacy](Privacy), [Security model](Security-Model) (en inglés).
- Alertas urgentes entre rondas de IA: [Watch](Watch) (en inglés).
- Más de un Wazuh: [Installation](Installation) (A3) y [Configuration](Configuration) (en inglés).

*Aplica a 0.21.0 · pasos 2–4 de la demo ejecutados sobre el código 0.19.0 (paso 1 sobre 0.15.0), pasos 5–8 comprobados con el código 0.18.0 · 2026-11-30*

---

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · **Español** · [Français](Getting-Started-FR) · [Deutsch](Getting-Started-DE)
