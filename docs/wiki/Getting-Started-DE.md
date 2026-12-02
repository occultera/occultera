# Erste Schritte: von der Demo zum ersten echten Bericht

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · [Español](Getting-Started-ES) · [Français](Getting-Started-FR) · **Deutsch**

**Für:** alle, die das Werkzeug zum ersten Mal installieren. **Ziel:** ein Bericht aus Ihrem eigenen Wazuh, den Sie
Feld für Feld geprüft haben. Planen Sie 10 Minuten für die Demo und 30–60 Minuten für die echte Anbindung ein.

Beginnen Sie mit der Demo. Sie zeigt jede Seite mit synthetischen Daten; so wissen Sie später, wie eine gesunde
Installation aussieht, bevor Ihr eigenes Wazuh, Ihre Zertifikate und Ihre Konten ins Spiel kommen.

## Voraussetzungen

| Was | Demo | Echtes Wazuh |
|---|---|---|
| Docker mit Compose | ja | ja (oder Kubernetes: [Kubernetes](Kubernetes) (auf Englisch)) |
| Wazuh Indexer erreichbar auf Port 9200 | – | ja |
| Wazuh-Server-API erreichbar auf Port 55000 | – | optional; ohne sie gibt es keinen Agenten- und Daemon-Zustand, keine Regelinfos und kein logtest |
| Ein Modell mit Tool-Calling (Funktionsaufrufen) | – (`mock`) | ja: gehostet oder lokal |
| Die Root-CA-Datei von Wazuh | – | ja, sofern die Zertifikate nicht öffentlich vertrauenswürdig sind |

## Schritt 1 — Demo starten

```sh
git clone https://github.com/occultera/occultera.git
cd occultera
cp .env.demo .env
docker compose up -d --build
```

**Erwartet:** `docker compose ps` zeigt `occultera` als laufend und nach etwa einer halben Minute als healthy.
`curl -fsS http://127.0.0.1:8080/healthz` antwortet mit HTTP 200.

**Falls nicht:** `docker compose logs occultera` nennt den Grund. Der häufigste ist eine aus `.env.example`
kopierte `.env`, in der `WDT_DEMO=true` oberhalb einer weiteren `WDT_DEMO=`-Zeile ergänzt wurde; die letzte Zeile
gewinnt. Verwenden Sie `.env.demo` unverändert.

## Schritt 2 — Anmelden

Öffnen Sie <http://127.0.0.1:8080> und melden Sie sich mit `demo-password-change-me` an (das `APP_PASSWORD` aus
`.env.demo`).

**Erwartet:** das Dashboard **Übersicht**: Kennzahlen mit Trendlinien, das Diagramm zum Alarmvolumen, die
ATT&CK-Taktikleiste und die Arbeitsliste mit einem fertigen Bericht, offenen Fragen und wartenden Empfehlungen. Die
Demo hat zwei Quellen mit derselben Geschichte: **Demo Wazuh** (4.x, wird zuerst angezeigt) und **Demo Wazuh 5.0
(preview)** — Wazuh 5.x im Testmodus; wechseln Sie über die Umgebungskacheln zwischen beiden.

**Falls nicht:** Führt die Anmeldung zurück zur Anmeldeseite, ist `COOKIE_SECURE=true` über unverschlüsseltes HTTP
gesetzt. `.env.demo` setzt den Wert auf `false`; prüfen Sie, dass Sie ihn nicht geändert haben.

## Schritt 3 — Einen Lauf mit den Demodaten starten

Klicken Sie auf **Jetzt prüfen** im Dashboard (oben rechts) oder auf der Seite **Berichte** der Umgebung in der
Seitenleiste.

**Erwartet:** Die Schaltfläche zeigt *Läuft…*, dann *Fertig — Bericht öffnen*. Die Demo nutzt den Anbieter `mock`:
Er schreibt einen Platzhalterbericht, ohne ein Modell aufzurufen; der Lauf dauert daher Sekunden und kostet nichts.

## Schritt 4 — Bericht und Empfehlungen lesen

1. Öffnen Sie den Bericht. Von oben nach unten: Zusammenfassung, Infrastruktur, Funde, Fragen des Assistenten, dann
   der Abschnitt **Daten** mit dem Vermerk *deterministische Abfragen — unabhängig von der KI*.
2. Beantworten Sie im Bericht die Frage unter **Fragen des Assistenten** und klicken Sie auf **Senden**.
3. Öffnen Sie **Empfehlungen** und entscheiden Sie über einen Fund (zum Beispiel *Bekanntes Rauschen (Baseline)*).
4. Öffnen Sie **Wissensbasis** und prüfen Sie, dass dort sowohl Ihre Antwort als auch Ihre Entscheidung gespeichert
   sind.

Jede dieser Seiten wird im [User guide](User-Guide) (auf Englisch) erklärt. Um ein echtes Modell mit denselben
synthetischen Daten auszuprobieren, setzen Sie die `LLM_*`-Variablen in `.env` und führen `docker compose up -d`
erneut aus.

## Schritt 5 — Die lesenden Wazuh-Konten anlegen

Verwenden Sie keine Admin-Zugangsdaten. Legen Sie die beiden Konten mit den Befehlen aus
[docs/permissions.md](https://github.com/occultera/occultera/blob/main/docs/permissions.md) (auf Englisch) an:

| Konto | Wo | Darf |
|---|---|---|
| `daily-triage` | Indexer | `wazuh-alerts-*` und `wazuh-states-vulnerabilities-*` lesen; alles auf `daily-triage-*` (die eigenen Daten) |
| `daily-triage` | Wazuh-API (optional) | Agenten, Manager-Status, Cluster-Status und Regeldateien lesen; logtest ausführen |

**Erwartet:** Die Prüfung am Ende des Indexer-Blocks liefert eine Anzahl:

```sh
curl -sS --cacert root-ca.pem -u 'daily-triage:PASSWORD' "https://<indexer>:9200/wazuh-alerts-*/_count"
```

**Falls nicht:** `401` bedeutet ein falsches Passwort oder ein fehlendes Rollen-Mapping. `403` bedeutet eine
fehlende Indexberechtigung. Bei wazuh-docker und wazuh-kubernetes können über die REST-API angelegte Benutzer
überschrieben werden, wenn `securityadmin` die YAML-Dateien neu lädt; tragen Sie sie dort ebenfalls ein (das
Berechtigungsdokument erklärt, wie).

## Schritt 6 — Die Installation auf Ihr Wazuh richten und die Verbindungen testen

Verlassen Sie die Demokonfiguration und beginnen Sie mit der Beispieldatei:

```sh
cp .env.example .env
openssl rand -hex 32          # use the output as APP_SECRET
mkdir -p config/certs
cp /path/to/root-ca.pem config/certs/root-ca.pem
vi .env
```

Die minimale `.env` für eine Umgebung steht unter [Installation](Installation) (auf Englisch, Abschnitt A2); alle
Variablen stehen unter [Configuration](Configuration) (auf Englisch). Dann:

```sh
docker compose up -d
docker compose exec occultera python -m app.check
```

`python -m app.check` testet den Indexer (Alarme, Schwachstellen, die eigenen Indizes der Anwendung), die
Wazuh-API, etwaige zusätzliche Quellen und das Modell, ohne einen Lauf zu starten. `--no-llm` überspringt den
Modellaufruf. Derselbe Test steckt hinter der Schaltfläche **Verbindungen testen** auf der Seite **Berichte** der
Umgebung.

**Erwartet:** Alle Prüfungen bestehen. Beheben Sie, was nicht besteht, bevor Sie weitermachen: Ein Lauf über eine
halb funktionierende Verbindung erzeugt einen Bericht mit blinden Flecken.

**Falls nicht:** siehe [Troubleshooting](Troubleshooting) (auf Englisch). Häufige Ursachen sind die CA-Datei (der
Pfad im Container ist `/app/config/certs/…`), ein API-Passwort, das die Wazuh-Passwortrichtlinie nicht erfüllt, und
ein Container, der im Produktionsmodus den Start verweigert. Die Logzeile nennt die Variable.

## Schritt 7 — Erster echter Lauf

Klicken Sie auf **Jetzt prüfen**. Ohne früheren Bericht ist das Fenster das konfigurierte Minimum
(`window_min_hours`); ab dem zweiten Lauf gilt „seit dem letzten erfolgreichen Lauf“.

**Erwartet:** ein Bericht innerhalb weniger Minuten. Die Dauer hängt vom Modell und von `max_tool_steps` ab.

## Schritt 8 — Den Bericht prüfen, bevor Sie ihm vertrauen

| Worauf achten | Was zu sehen sein sollte | Falls nicht |
|---|---|---|
| Fenster | der erwartete Zeitraum | ein fehlgeschlagener Lauf verschiebt das Fenster nicht; der nächste beginnt beim letzten erfolgreichen Lauf |
| Infrastruktur | Indexer-Status, Festplatte, Agenten, Daemons | leere Agenten- und Daemon-Felder bedeuten, dass die Wazuh-API nicht konfiguriert ist oder keine Berechtigung hat |
| Stufenverteilung, Häufigste Regeln | Zahlen, die für denselben Zeitraum zu Ihrem Wazuh-Dashboard passen | `alerts_index` und die Zeitzone (`TZ`) prüfen |
| Erfassungsfehler (blinde Flecken) | keine | jeder Eintrag ist eine fehlgeschlagene Abfrage; der zugehörige Abschnitt ist leer, nicht „alles in Ordnung“ |
| Funde | jeweils mit Belegen und einer Einstufung | ein Bericht, der nur Zustandsmeldungen auflistet, bedeutet, dass das Modell gescheitert ist; die Zusammenfassung sagt das |
| KI-Werkzeugaufrufe | eine Zahl größer als null | null Aufrufe bedeuten meist, dass das Modell kein Tool-Calling unterstützt |

Machen Sie danach dieselben drei Dinge wie in der Demo: über einen Fund entscheiden, eine Frage beantworten und beides
in der Wissensbasis wiederfinden. Der nächste Lauf liest beides.

## Wie es weitergeht

- Vor dem Produktivbetrieb: [Security checklist](Security-Checklist) (auf Englisch).
- Was an das Modell geht und was nicht: [Privacy](Privacy), [Security model](Security-Model) (auf Englisch).
- Dringende Alarme zwischen den KI-Runden: [Watch](Watch) (auf Englisch).
- Mehr als ein Wazuh: [Installation](Installation) (A3) und [Configuration](Configuration) (auf Englisch).

*Gilt für 0.20.0 · Demo-Schritte 2–4 auf dem Code von 0.19.0 ausgeführt (Schritt 1 auf 0.15.0), Schritte 5–8 gegen den Code von 0.18.0 geprüft · 2026-11-30*

---

[English](Getting-Started) · [Türkçe](Getting-Started-TR) · [Español](Getting-Started-ES) · [Français](Getting-Started-FR) · **Deutsch**
