# HTTPS Plus – Entwickler- und Betreiberhandbuch

**Version 0.1.0 · Experimenteller Quellcode-Prototyp · 28. Dezember 2026**

## 1. Zweck

HTTPS Plus ist ein offenes Sicherheitsprofil für bestehendes HTTPS und eine Rust-Referenzimplementierung. Es nutzt unveränderte, etablierte TLS- und HTTP-Standards, statt einen inkompatiblen Transport oder eigene Kryptografie zu erfinden. Die Bezeichnung ist ein Projektname, kein offizielles Internetprotokoll und kein Gütesiegel.

Das Ziel ist, Sicherheitsvorgaben in prüfbaren Code zu verwandeln: TLS 1.3, keine Early Data, wahlweise verbindliche Client-Zertifikate, begrenzte Ressourcen, kontrollierte Weiterleitung an eine bestehende lokale Anwendung und klare Dokumentation. Ein bereits entsprechend konfigurierter HTTPS-Dienst kann dieselben Schutzeigenschaften besitzen.

## 2. Funktionsweise

```text
Client ───── TLS 1.3, HTTPS ───── HTTPS Plus ── HTTP lokal ── Anwendung
   prüft Serverzertifikat        prüft Anfrage               prüft Benutzerrechte
   optional Clientzertifikat    und Grenzwerte              und Geschäftsdaten
```

Das Profil public ist für kompatible Browser und Clients gedacht. Das Profil mutual verlangt zusätzlich ein Client-Zertifikat, das von der konfigurierten Client-CA akzeptiert wird. Die beiden Profile laufen auf getrennten Listenern: Eine fehlgeschlagene mTLS-Anmeldung wird niemals auf public zurückgestuft.

Ein Gateway kann keine sichere Anwendung ersetzen. Nur die Verbindung Client–Gateway ist TLS-verschlüsselt. Der Backend-Verkehr bleibt lokal und unverschlüsselt. Die Anwendung muss gegen direkte Zugriffe isoliert werden.

## 3. Voraussetzungen und Teststart

Installiere Rust über https://rustup.rs/, Git, OpenSSL, curl sowie Python 3 für den Beispielserver und die Tests. Unter Linux wird für native Abhängigkeiten gegebenenfalls eine C-Toolchain benötigt. Die Bash-Skripte sind für Linux/macOS oder WSL vorgesehen.

Öffne ein Terminal im entpackten Projektordner:

```bash
bash scripts/dev-pki.sh
cargo generate-lockfile
cargo fmt --all
cargo build --locked
cargo run --locked -- check --config config/public.toml
cargo run --locked -- serve --config config/public.toml
```

In einem zweiten Terminal:

```bash
curl --cacert certs/server-ca.pem https://localhost:8443/_https_plus/policy
```

Die Testzertifikate sind ausschließlich für lokale Entwicklung. Installiere die Test-CA nicht global, verwende nicht curl -k und lade niemals private Schlüssel zu GitHub hoch.

### mTLS testen

```bash
cargo run --locked -- serve --config config/mutual.toml
```

Dann in einem zweiten Terminal:

```bash
curl --cacert certs/server-ca.pem \
  --cert certs/client.pem --key certs/client.key \
  https://localhost:8444/_https_plus/policy
```

Ohne vertrauenswürdiges Client-Zertifikat muss die TLS-Verbindung scheitern. Die Client-CA ist vom Server-CA-Vertrauensbereich getrennt. Das Zertifikat ersetzt keine Benutzerrollen oder feingranulare Rechteprüfung.

## 4. Bestehende Anwendungen einführen

Starte zunächst den lokalen Python-Beispielserver:

```bash
python3 examples/echo_backend.py 9000
```

Entferne das Kommentarzeichen vor upstream in config/public.toml:

```toml
upstream = "127.0.0.1:9000"
```

Starte das Gateway neu und rufe https://localhost:8443/test mit curl und der Test-CA auf. Die URL wird zur gerade konfigurierten Anwendung weitergeleitet. Clients können keine fremde Adresse auswählen. HTTP-Methoden, Pfad, Query und zulässige Header werden weitergeleitet; der Host zum Backend ist dessen feste Loopback-Adresse. Für externe URLs verwendet eine entsprechend konfigurierte Anwendung die neu gesetzten X-Forwarded-Host und X-Forwarded-Proto.

Bei echtem Betrieb braucht die öffentliche Domain ein gültiges Serverzertifikat, eine eindeutig konfigurierte Authority und eine Firewall-/Routing-Konfiguration. Die Beispieldatei bindet standardmäßig lokal; sie veröffentlicht nichts im Internet.

## 5. Analysieren

```bash
cargo run --locked -- probe \
  --connect 127.0.0.1:8443 --server-name localhost \
  --authority localhost:8443 --ca certs/server-ca.pem
```

check prüft Konfiguration und lädt Schlüssel sowie Zertifikate, ohne den Dienst zu starten. probe baut eine zertifikatsgeprüfte Internetstandard-Verbindung auf. Es meldet tatsächlich beobachtete Version, Cipher Suite, ALPN, HTTP-Status und Header getrennt von den Angaben des Servers. Das JSON ist keine Beglaubigung.

Automatisierte lokale Negativtests:

```bash
cargo test --locked --all-targets
cargo build --locked
bash scripts/smoke-test.sh target/debug/https-plus
```

Die Suite prüft unter anderem TLS 1.2, falsche CA/Hostname, fehlendes/falsches Client-Zertifikat, falschen Host, Methoden, Body-Limits und Header-Manipulationen. Die Spezifikation, Bedrohungsanalyse und Prüfmatrix stehen in den englischen Dokumenten für internationale Entwickler.

## 6. GitHub veröffentlichen

Erstelle ein leeres Repository (beispielsweise https-plus). Im Projektordner:

```bash
cargo fmt --all
cargo generate-lockfile
cargo build --locked
cargo test --locked --all-targets
git init
git add .
git status
git commit -m "Initial HTTPS Plus reference implementation"
git branch -M main
git remote add origin https://github.com/DEIN-NAME/https-plus.git
git push -u origin main
```

Ersetze DEIN-NAME durch deinen GitHub-Benutzernamen. Kontrolliere vor dem Commit git status: certs und private Schlüssel dürfen nicht aufgenommen werden. Authentifiziere dich über die von GitHub unterstützten Methoden; keine Zugangsdaten im Repository oder in der URL. Die CI startet bei Push und Pull Request. Kontrolliere die Ergebnisse im Actions-Tab. Erst nach erfolgreicher Prüfung sollte eine Version veröffentlicht werden. Vor einem Sicherheitseinsatz muss die Freigabe-Checkliste vollständig abgearbeitet werden.

Der Quellcode enthält einen Apache-2.0-Lizenzvorschlag. Überprüfe die Lizenzentscheidung und lege einen offiziellen privaten Sicherheitsmeldeweg an.

## 7. Warum diese Entscheidungen?

| Entscheidung | Nutzen | Nachteil |
| --- | --- | --- |
| TLS 1.3 exklusiv | ältere Versionen ausgeschlossen | ältere Clients inkompatibel |
| Keine TLS Early Data / Session-Tickets | keine 0-RTT-Wiederholung im Profil | mehr Handshake-Last |
| Optional striktes mTLS-Profil | zusätzliche Client-Authentisierung | Zertifikatsverwaltung nötig |
| Fester lokaler Upstream | kein frei wählbares Proxy-Ziel | keine entfernte Backend-Anbindung |
| Kleinere Body-/Zeitgrenzen | Ressourcenverbrauch begrenzt | keine großen Streams |
| HSTS/nosniff/no-referrer | Browser-Sicherheitsvorgaben | HSTS muss sorgfältig eingeführt werden |

Bestehendes korrekt konfiguriertes TLS 1.3 wird nicht kryptografisch stärker. HTTPS Plus verspricht ein überprüfbares, konservatives Deploymentprofil.

## 8. Betrieb und Fehler

Ein Gateway-Health-Check zeigt nur, ob die Verbindung und der Gateway funktionieren. Ein separates Backend-Readiness-Monitoring ist erforderlich. Zertifikate werden beim Start gelesen: Erneuerung und Rotation erfordern einen kontrollierten Neustart. Striktes Logging protokolliert keine Request-URLs, Payloads, Geheimnisse oder Zertifikate; Status-/Betriebsmetadaten können dennoch Rückschlüsse zulassen.

Bei 421 muss Host/Port exakt zur Authority passen. 413 bedeutet zu großer Request, 502 Backend-Fehler oder zu große Antwort, 504 Backend-Timeout. Fehlgeschlagene TLS-Verbindungen liefern möglicherweise gar keinen HTTP-Status.

## 9. Grenzen und nächste Schritte

Diese Vorschau ist **nicht kompiliert oder unabhängig sicherheitsgeprüft**. Der Entwicklungsrechner hatte keine Rust-Toolchain. OpenSSL-PKI und Shellsyntax wurden geprüft; GitHub Actions ist für die weiteren Tests vorbereitet. Es gibt noch kein Cargo.lock, keine verifizierte Release-Binärdatei, keinen unabhängigen Audit und keine Benchmarks.

Geplanter Ausbau (nicht implementiert): ausführlichere Parser-/Fuzztests, überprüfte Paketierung für mehrere Plattformen, SBOM, signierte Builds, Hot-Reload, CA-/Revocation-Strategie, Metriken und belastungsgeprüfte Ressourcensteuerung. HTTP/2 und HTTP/3 erst nach separater Spezifikation und Tests. Keine Eigenentwicklung von Verschlüsselungsalgorithmen.

Weiterlesen:
- [Technische Spezifikation](SPECIFICATION.md)
- [Bedrohungsmodell](THREAT-MODEL.md)
- [Betriebsanleitung](OPERATIONS.md)
- [Prüfmatrix und Freigabe](VALIDATION.md)
- [Sicherheitsrichtlinie](../SECURITY.md)
