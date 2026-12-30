# netio.patchman Benutzerhandbuch

🇩🇪 **Deutsch** · 🇬🇧 [English](usage.md) · 🇹🇷 [Türkçe](kullanim.md) · 🇷🇺 [Русский](usage.ru.md) · ⏱️ Lesezeit: etwa 45 Minuten

Dieses Dokument beschreibt die tägliche Nutzung der Weboberfläche. Die Namen von Seiten, Schaltflächen und Einstellungen
sind die der deutschen Oberfläche (wählbar unter **Mein Profil → Sprache der Oberfläche**).
Zurück zur [README](../README.de.md) · [Installationsanleitung (Englisch)](installation.md) · [REST-API (Englisch)](api.en.md) ·
[Live-Demo](https://alptekinsunnetci.github.io/netio.patchman/demo/en/dashboard.html)

## Rollen

| Rolle | Berechtigungen |
|---|---|
| **Administrator** | Alles: Benutzerverwaltung, Einstellungen, Registrierungsschlüssel, geplante Updates, Entfernen von Servern |
| **Operator** | Ansehen, Update-Aufträge starten, Inventar aktualisieren, Status von Befunden ändern |
| **Betrachter** | Nur Ansehen und CSV-Export |

### Gruppenbasierter Zugriff

Ein Operator oder Betrachter kann auf die Server bestimmter Gruppen beschränkt werden (z. B. sieht das Web-Team nur die Gruppe „Web“, ein Kunde nur seine eigene Gruppe). Wählen Sie **Benutzer → (Benutzer) → Serverzugriff → Nur die Server der ausgewählten Gruppen** und haken Sie die Gruppen an.

Ein beschränkter Benutzer:

- sieht nur die Server dieser Gruppen, deren Befunde, Updates und Aufträge sowie die Benachrichtigungen zu diesen Servern; auch das Starten von Aufträgen, das Ändern von Status und **Korrektur anwenden** wirken nur auf diesen Servern,
- sieht keine Zeitpläne, keine Agentenverwaltung und keine flottenweiten Trenddiagramme,
- die API-Schlüssel des Benutzers arbeiten mit derselben Beschränkung.

Ein aus der Gruppe entfernter Server wird für diese Benutzer unsichtbar. Ein beschränkter Benutzer ohne Gruppe sieht keine Server. Administratoren sehen immer alle Server.

## Dashboard

Zeigt den Gesamtzustand der Infrastruktur:

- **Kritische Schwachstellen:** die Zahl der kritischen Schwachstellen, die auf eine Korrektur warten.
- **Ausgenutzte Schwachstellen:** Schwachstellen im CISA-KEV-Katalog, also bekanntermaßen aktiv ausgenutzte. Sie stehen immer an erster Stelle.
- **Ausstehende Sicherheitsupdates:** Updates aus dem Sicherheits-Repository der Distribution, die noch nicht installiert sind.
- **Offline-Agenten:** Agenten, die sich nicht innerhalb der eingestellten Zeit verbunden haben.
- **Warten auf Neustart:** Server, auf denen ein neuer Kernel oder neuer Microcode installiert, aber noch nicht neu gestartet wurde, und wie lange der älteste davon schon wartet.

Klicken Sie auf eine Karte, um die passende gefilterte Liste zu öffnen.

Der Abschnitt **Meine beobachteten Pakete** zeigt den Zustand von Paketen, die Sie im Blick behalten möchten, etwa nginx oder mariadb, über alle Server hinweg: auf wie vielen Servern das Paket installiert ist, wie viele verschiedene Versionen laufen, auf wie vielen Servern ein Update aussteht und die Zahl der offenen Schwachstellen mit dem höchsten Schweregrad. Um ein Paket zu beobachten, klicken Sie auf den Stern neben seinem Namen im Reiter **Installierte Pakete** eines Servers, auf der Seite **Pakete** oder auf der Paketseite. Ein erneuter Klick auf den Stern entfernt es wieder. Die Liste ist persönlich: Jeder Benutzer hat seine eigene, auch Betrachter können eine Liste führen. Ein Benutzer kann höchstens 100 Pakete beobachten. Auf Gruppen beschränkte Benutzer sehen nur den Zustand auf ihren eigenen Servern.

Der Abschnitt **Täglicher Verlauf** zeigt die letzten 30 Tage in vier kleinen Diagrammen: kritische und hohe Schwachstellen (CVEs), aktiv ausgenutzte Schwachstellen (KEV), offene Befunde und ausstehende Sicherheitsupdates. Fahren Sie mit der Maus über ein Diagramm (oder verwenden Sie die Pfeiltasten, während es ausgewählt ist), um den Wert eines Tages zu sehen. **Tageswerte als Tabelle anzeigen** öffnet dieselben Daten als Tabelle. Der Server schreibt den Zustand der Flotte alle 15 Minuten in den Datensatz des Tages; Tage, an denen der zentrale Server nicht lief, bleiben als Lücke. Das Diagramm erscheint ab dem zweiten Tag.

## Serverinventar

Listet jeden Server mit Betriebssystem, letzter Verbindung, offenen Schwachstellen (nach Schweregrad) und ausstehenden Updates. Klicken Sie auf einen Servernamen, um seine Detailseite zu öffnen:

- **Schwachstellen:** die Befunde auf diesem Server. Das Suchfeld filtert nach CVE-Nummer, Titel oder Paketname. Unter Debian/Ubuntu werden Befunde unter dem Namen des Quellpakets erfasst, Sie können aber auch nach dem Namen des Binärpakets suchen: `mariadb-server` findet die Befunde des Quellpakets `mariadb`.
- **Ausstehende Updates:** aktualisierbare Pakete. Das Suchfeld filtert nach Paketname, unter Windows nach KB-Nummer, Titel oder CVE. Wählen Sie Pakete aus und verwenden Sie **Ausgewählte Pakete aktualisieren**, um nur diese zu installieren.
- **Installierte Pakete:** alle Pakete und ihre Versionen. Der Stern neben einem Paketnamen fügt das Paket Ihrer Beobachtungsliste hinzu.
- **Beobachtet:** die auf diesem Server installierten beobachteten Pakete, jeweils mit installierter Version, gegebenenfalls einer neueren Version und offenen Schwachstellen. Um ein Paket hinzuzufügen, geben Sie seinen Namen ein und klicken Sie auf **Beobachten**. Pakete mit einem Update lassen sich auch hier auswählen und aktualisieren.
- **Container:** die laufenden Docker- und Podman-Container nach Image, mit den in jedem Image gefundenen Schwachstellen (siehe [Container](#container)).
- **Auftragsverlauf:** die auf diesem Server ausgeführten Aufträge.
- **Systeminformationen:** Hardware, Agentendetails und Notizen.

Schaltflächen oben auf der Seite:

- **Inventar aktualisieren:** fordert den Agenten auf, seine Paketliste sofort erneut zu senden.
- **Sicherheitsupdates installieren:** installiert nur Sicherheitsupdates.
- **Alle Updates installieren:** installiert alle ausstehenden Updates.

### Massenaktionen auf mehreren Servern

Haken Sie Server in der Liste Serverinventar an (das Kästchen in der Kopfzeile wählt alle Server der Seite aus). Wählen Sie dann die Aktion in der Leiste **Auf ausgewählten Servern:** oben und klicken Sie auf **Anwenden**:

- Sicherheitsupdates
- Alle Updates
- Inventar aktualisieren
- Agentenupdate

In Kombination mit Filtern erledigen Sie eine Aktion wie „Sicherheitsupdates auf allen Ubuntu-Servern mit ausstehenden Updates installieren“ mit wenigen Klicks. Server mit ausgeschalteten Remote-Updates werden übersprungen und in der Ergebnismeldung aufgeführt.

Die Kennzeichnung „Neustart erforderlich“ bedeutet, dass der Server neu gestartet werden muss, damit installierte Updates (z. B. ein Kernel) wirksam werden. Ihr Tooltip und der Reiter **Systeminformationen** des Servers zeigen, seit wann er wartet. Die Erkennung hängt von der Distribution ab: `/var/run/reboot-required` unter Ubuntu, Vergleich der Kernel unter `/boot` mit dem laufenden Kernel unter Debian, `needs-restarting -r` in der RHEL-Familie, `zypper needs-rebooting` unter SUSE, Vergleich des installierten `linux-*`-Pakets mit dem laufenden Kernel unter Alpine. Ist `needrestart` installiert, wird auch neuer Microcode berücksichtigt. netio.patchman startet Server nie von sich aus neu.

### Plattform

Der Agent meldet die Plattform, auf der der Server läuft: virtuelle Maschinen wie VMware, Hyper-V, KVM/QEMU, Xen, VirtualBox, Amazon EC2, Google Compute Engine, Docker-/Podman-/LXC-Container oder physische Hardware. Erkannt wird sie mit `systemd-detect-virt`, ohne dieses Programm (z. B. unter Alpine) anhand von DMI-Daten und Container-Merkmalen, unter Windows anhand der BIOS-Daten. Der Filter **Plattform** im Serverinventar listet zum Beispiel nur physische Server oder nur virtuelle VMware-Maschinen. Agenten älter als 0.3.0 zeigen die Plattform als „Unbekannt“, bis sie aktualisiert werden.

### Windows-Server

Windows-Server erscheinen in denselben Listen wie Linux-Server; ihre Betriebssystem-ID ist `windows` (dieser Name wird in Filtern und im Geltungsbereich von Zeitplänen verwendet). Unterschiede:

- Der Reiter **Ausstehende Updates** listet statt Paketen die Updates von Windows Update: KB-Nummer, Titel, Microsoft-Schweregrad, Klassifizierung (Security Updates, Update Rollups usw.) und Veröffentlichungsdatum. Hat Windows Update die CVEs eines Updates gemeldet, wird ihre Anzahl neben dem Titel angezeigt. Wählen Sie Updates aus und verwenden Sie **Ausgewählte Pakete aktualisieren**, um nur diese KBs zu installieren.
- Der Reiter **Installierte Pakete** zeigt die Programme der Liste „Programme und Features“. Diese Programme werden nicht auf Schwachstellen gescannt.
- Auf Servern mit **winget** (App Installer) werden auch Updates von Drittanbieterprogrammen (Chrome, 7-Zip, Git usw.) unter Ausstehende Updates mit der Klassifizierung **winget** aufgeführt und mit **Alle Updates** oder als ausgewählte Pakete installiert (ein Sicherheitsupdate-Auftrag installiert sie nicht). Da der Agent als SYSTEM läuft, sind nur für alle Benutzer installierte Programme sichtbar. Windows Server 2016/2019/2022 haben meist keinen App Installer; ohne winget ist die Funktion automatisch aus. `PATCHMAN_WINGET=false` schaltet sie ab.
- **Schwachstellen:** Die von jeder ausstehenden KB behobenen CVEs stammen aus dem Microsoft Security Update Guide. In einem Befund ist das **Betroffene Paket** die KB-Nummer, die **Installierte Version** der Windows-Build des Servers (z. B. `10.0.20348.2700`) und die **Korrigierte Version** der Build, der die Korrektur enthält. Liegt ein Server mehrere Monate zurück, werden die CVEs früherer Monate, die durch das ausstehende kumulative Update ersetzt wurden, unter derselben KB angezeigt; die Installation dieser einen KB schließt sie alle. **Korrektur anwenden** installiert die KB. Updates, für die Microsoft keine CVE-Zuordnung veröffentlicht (etwa manche kumulativen .NET-Updates), werden als Sicherheitsupdates aufgeführt, erzeugen aber keine CVE-Befunde.
- **Update-Aufträge** laden und installieren über Windows Update; die Auftragsausgabe zeigt das Ergebnis für jede KB (installiert oder nicht installiert, mit Ergebniscode und HRESULT). Die Prüfung des Ergebnisses funktioniert wie unter Linux. Erfordert eine Installation einen Neustart, vermerkt die Ausgabe das, und der Server wird mit „Neustart erforderlich“ gekennzeichnet. Der Neustartbedarf wird aus Windows Update und den Aufzeichnungen der Windows-Komponentenwartung (CBS) gelesen.
- Die Schaltfläche **Neu starten** führt unter Windows `shutdown.exe /r /t 60` aus. Angemeldete Benutzer sehen die Warnung.
- **Dienste, die neu gestartet werden müssen** werden unter Windows nicht erkannt; Updates fordern bei Bedarf ohnehin einen Neustart an.
- Die Plattform wird aus Hersteller und Produktname des BIOS (SMBIOS) erkannt (Hyper-V, VMware, KVM usw.).

### Nicht zu aktualisierende Pakete

Wenn bestimmte Pakete bei keinem Update-Auftrag verändert werden dürfen (ein Datenbankserver, der Kernel, eine KB, die bekanntermaßen Probleme verursacht), legen Sie eine Musterliste an:

- **Einstellungen → Updates:** für alle Server,
- **Servergruppen → Gruppe:** für die Server der Gruppe,
- **Server → Systeminformationen → Nicht zu aktualisierende Pakete:** für einen Server.

Muster werden durch Kommas, Leerzeichen oder Zeilenumbrüche getrennt; `*` und `?` sind erlaubt (`kernel*`, `mysql-*`, `KB5034439`, `7zip.7zip`). Die drei Listen werden zusammengeführt. Der zentrale Server übergibt die Liste mit dem Auftrag an den Agenten; der Agent überspringt passende Pakete und vermerkt das in der Auftragsausgabe. Das gilt für jeden Auftrag aus dem Panel, für Zeitpläne, **Korrektur anwenden** und die API. Im Reiter Ausstehende Updates tragen diese Pakete die Kennzeichnung **Ausgeschlossen**; ihre Schwachstellen werden weiterhin angezeigt.

Hinweis: Unter SUSE lassen sich Sicherheitspatches (`zypper patch`) nicht nach Paketnamen filtern; ist eine Liste definiert, läuft der SUSE-Sicherheitsauftrag nicht. Verwenden Sie stattdessen **Alle Updates** oder ausgewählte Pakete.

### Live-Kernel-Patching (KernelCare, Livepatch)

Ist KernelCare (`kcarectl`) oder Canonical Livepatch (`canonical-livepatch`) installiert, meldet der Agent dies; es wird im Kopfbereich des Servers und unter **Systeminformationen** angezeigt.

- **KernelCare (RPM-Distributionen: CloudLinux, AlmaLinux, Rocky, RHEL):** Kernel-Befunde werden anhand der Kernelversion bewertet, bis zu der KernelCare gepatcht hat (`kcarectl --uname`). Wird ein neues Kernelpaket installiert, das KernelCare bereits abdeckt, wird der Server nicht mit „Neustart erforderlich“ gekennzeichnet; aktualisierte Kernbibliotheken wie glibc oder systemd erfordern weiterhin einen Neustart.
- **Canonical Livepatch (Ubuntu):** Von Livepatch geschlossene CVEs zählen bei Kernelpaketen nicht als offen. Der Neustarthinweis zur Aktivierung eines neuen Kernelpakets bleibt bestehen.
- Unter Debian/Ubuntu lässt sich die KernelCare-Version keiner Paketversion zuordnen, daher folgen Kernel-Befunde der Paketversion.

### Container

Auf Linux-Servern mit Docker oder Podman listet der Agent (1.2.0 oder neuer) die laufenden Container auf und liest das Betriebssystem (`os-release`) und die Paketdatenbank jedes Images: dpkg (auch distroless `status.d`), apk und rpm. Die Image-Pakete werden auf dieselbe Weise wie die eigenen Pakete des Servers mit OSV abgeglichen, und zwar anhand der Distribution des Images selbst (ein Debian-12-Image auf einem Ubuntu-Host wird als Debian 12 abgeglichen).

- Der Reiter **Container** gruppiert Container nach Image: Containernamen, Image-Referenz, Runtime, Betriebssystem des Images, Paketanzahl und die Schwachstellen mit Schweregrad, CVSS, installierter und korrigierter Version.
- Container-Befunde werden getrennt von Server-Befunden geführt: Sie fließen nicht in den Sicherheitswert, SLAs, Benachrichtigungen oder Compliance-Berichte ein und haben keinen Status-Workflow. Behoben werden sie durch Neubau des Images; netio.patchman verändert keine Container.
- Der Agent führt nie Befehle in Containern aus. Er liest die Dateien über das Root-Dateisystem des Containers (`/proc/<pid>/root`, sonst das Overlay-Verzeichnis) und weist symbolische Links zurück, die aus dem Container herausführen. rpm-Datenbanken werden mit `rpm --root` des Hosts gelesen; auf einem Host ohne `rpm` werden RPM-basierte Images als „Nicht lesbar“ angezeigt.
- Images ohne Paketdatenbank (`scratch`, statische Binärdateien) oder mit einer nicht unterstützten Distribution werden nur als Inventar aufgeführt.
- Auf einem Server schalten Sie die Funktion mit `PATCHMAN_CONTAINERS=false` in `agent.env` ab. Die API liefert alles über `GET /api/v1/hosts/{id}/containers`.
- **Kubernetes-Knoten:** Auf Knoten mit containerd oder CRI-O findet der Agent (1.3.0 oder neuer) die Pod-Container über `crictl`; als Runtime wird `containerd` bzw. `cri-o` angezeigt. Erreicht `crictl` mit seiner eigenen Konfiguration (`/etc/crictl.yaml`) keine Runtime, werden die bekannten Sockets von k3s/RKE2, MicroK8s, containerd und CRI-O versucht. Ein bereits über Docker oder Podman erfasster Container wird nicht doppelt aufgeführt. Auf dem Knoten muss `crictl` installiert sein.

### Anwendungsabhängigkeiten

Der Agent (1.3.0 oder neuer) sucht in den Anwendungsverzeichnissen nach Lock-Dateien von Sprach-Paketmanagern, Metadaten installierter Pakete, Go-Binärdateien und Java-Archiven. Die gefundenen Bibliotheken werden mit OSV abgeglichen; so erscheinen neben den Schwachstellen der Betriebssystempakete auch die der Bibliotheken, die mit Anwendungen ausgeliefert werden.

| Ökosystem | Gelesene Dateien |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| PyPI | `poetry.lock`, `Pipfile.lock`, `requirements*.txt` (nur mit `==` festgelegte Versionen), `site-packages`-/`dist-packages`-Verzeichnisse (einschließlich virtueller Umgebungen und pip-Installationen unter `/usr/local`) |
| Composer (Packagist) | `composer.lock`, `vendor/composer/installed.json` |
| RubyGems | `Gemfile.lock`, `gems.locked` |
| crates.io | `Cargo.lock` |
| NuGet | `packages.lock.json`, `*.deps.json` |
| Go | die Modulliste in mit Go erstellten Binärdateien |
| Maven | `pom.properties` in `.jar`-, `.war`- und `.ear`-Archiven (einschließlich verschachtelter Archive) |

- Standard-Suchverzeichnisse sind unter Linux `/var/www`, `/srv`, `/opt`, `/home`, `/usr/local/bin`, `/usr/local/lib` und `/usr/local/share`, unter Windows `C:\inetpub` und `C:\ProgramData`. `PATCHMAN_APP_PATHS` in `agent.env` (absolute Pfade, durch Kommas getrennt) ersetzt diese Liste; `PATCHMAN_APPS=false` schaltet die Suche ab.
- Die Suche läuft im Hintergrund höchstens alle 6 Stunden und verzögert keinen Check-in. Ihr Ergebnis wird im Zustandsverzeichnis des Agenten gespeichert, sodass nach einem Neustart nicht erneut gesucht wird. Dateien werden nur gelesen; es wird weder ein Paketmanager noch ein Befehl ausgeführt. `node_modules`, `.git`, Cache- und Papierkorbverzeichnisse werden übersprungen, symbolische Links innerhalb des Baums werden nicht verfolgt, und die Suche wechselt nicht in ein anderes Dateisystem (etwa einen Netzwerk-Mount).
- Der Reiter **Anwendungen** listet die Schwachstellen (Schweregrad, CVSS, Paket, installierte und korrigierte Version, Datei) und die gefundenen Dateien (Pfad, Ökosystem, Typ, Paketanzahl, Schwachstellen).
- Wie Container-Befunde werden Anwendungsbefunde getrennt von Server-Befunden geführt: Sie fließen nicht in den Sicherheitswert, SLAs, Benachrichtigungen oder Compliance-Berichte ein und haben keinen Status-Workflow. Behoben werden sie durch Aktualisieren der Abhängigkeiten der Anwendung; netio.patchman verändert keine Anwendungsdateien. Die API bietet `GET /api/v1/hosts/{id}/applications`.

### Software-Stückliste (SBOM)

Der Reiter **Installierte Pakete** hat die Schaltflächen **SBOM (CycloneDX)** und **SBOM (SPDX)**, die das Paketinventar des Servers als Software-Stückliste herunterladen:

- **CycloneDX 1.6 JSON** listet jedes Paket mit seiner Package-URL (purl: `pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12`) sowie die Schwachstellen des Servers (außer behobenen) mit Schweregrad, Score und ihrem Triage-Status: offen = `in_triage`, in Bearbeitung = `exploitable` / `update`, Risiko akzeptiert = `exploitable` / `will_not_fix`, Fehlalarm = `false_positive`, mit der Notiz als Detail.
- **SPDX 2.3 JSON** listet die Pakete mit purls und die Beziehungen (Betriebssystem CONTAINS Paket); Schwachstellen enthält es nicht.

Dieselben Schaltflächen auf der Seite **Serverinventar** laden eine Datei je aufgelistetem Server (der aktuelle Filter gilt) in einem ZIP-Archiv herunter. Paketnamen und Versionen werden so geschrieben, wie der Paketmanager sie meldet. Windows-Programme haben keinen purl-Typ und werden mit Name und Version aufgeführt. Exporte werden im Prüfprotokoll erfasst; die API bietet `GET /api/v1/hosts/{id}/sbom?format=cyclonedx|spdx`.

## Servergruppen

Ordnen Sie Server in Gruppen wie „Produktion“, „Test“ oder „Datenbank“ ein. Ein Server kann mehreren Gruppen angehören.

- **Gruppen anlegen, umbenennen, löschen:** auf der Seite **Servergruppen** (nur Administratoren). Das Löschen einer Gruppe löscht ihre Server nicht.
- **Server hinzufügen und entfernen (Operatoren und Administratoren):** Haken Sie Server im Serverinventar an, wählen Sie die Gruppe in der Leiste **Ausgewählte Server zur Gruppe:** und klicken Sie auf **Zur Gruppe hinzufügen** oder **Aus der Gruppe entfernen**. Die Gruppen eines einzelnen Servers lassen sich auch auf seiner Detailseite unter **Systeminformationen → Gruppen** ändern.
- **Verwendung:** Das Serverinventar lässt sich nach Gruppe filtern; geplante Updates können eine Gruppe als Ziel haben; Compliance-Berichte lassen sich für eine Gruppe erstellen. Die Gruppenseite zeigt die Zahl der kritischen und der KEV-Schwachstellen der Gruppe.

Ein Zeitplan mit einer Gruppe als Ziel gilt für die Mitglieder der Gruppe zum Zeitpunkt seiner Ausführung; später zur Gruppe hinzugefügte Server sind ebenfalls abgedeckt. Wird die Gruppe gelöscht, werden diese Zeitpläne deaktiviert und ihre Ziele geleert; sie wechseln nie von selbst auf alle Server.

### Dienste und Server neu starten

Ersetzt ein Update eine Bibliothek, die ein laufender Dienst verwendet (z. B. `libssl3`, `libc6`), führt der Dienst die alte Version im Speicher weiter aus, bis er neu gestartet wird. Der Agent erkennt diese Dienste bei jeder Inventarisierung:

- Debian/Ubuntu: mit dem Paket `needrestart`. Ist es nicht installiert, installieren Sie es mit `apt install needrestart`. Ist es installiert, starten apt-Upgrades Dienste bereits von selbst neu.
- RHEL-Familie: mit `needs-restarting -s` (`dnf-utils` / `yum-utils`).
- SUSE: mit `zypper ps`.

Die erkannten Dienste werden im Abschnitt **Dienste, die neu gestartet werden müssen** der Serverseite aufgeführt. Operatoren wählen Dienste aus und starten sie mit **Ausgewählte Dienste neu starten** neu. Dienste, deren Neustart Sitzungen beenden oder das Netzwerk trennen könnte (dbus, systemd-logind, NetworkManager, getty usw.), und der Agent selbst werden übersprungen; für diese muss der Server neu gestartet werden. Nach dem Auftrag prüft der Agent, ob die Dienste wirklich erneuert wurden.

Die Schaltfläche **Neu starten** auf der Serverseite startet den Server nach einer Minute neu. Durch die Verzögerung erreicht das Ergebnis noch das Panel, und angemeldete Benutzer werden gewarnt. Ist der Server wieder erreichbar, sendet der Agent ein neues Inventar, und die Kennzeichnung „Neustart erforderlich“ verschwindet. Beide Aktionen erfordern eingeschaltete Remote-Updates und werden im Prüfprotokoll festgehalten.

## Schwachstellen

Erkannte Schwachstellen werden beginnend mit der kritischsten aufgeführt. Aktiv ausgenutzte Schwachstellen tragen die Kennzeichnung **KEV**.

Auf der Detailseite einer Schwachstelle:

- **Originalbeschreibung:** die offizielle Beschreibung aus dem CVE-Datensatz, in ihrer Quellsprache (meist Englisch) und unverändert.
- **Empfehlung:** welches Paket auf welche Version zu aktualisieren ist.
- **Herstellerhinweis:** von der Distribution veröffentlichte Hinweise (DSA, USN, ALSA, RHSA usw.); unter Windows die KB, die die Schwachstelle behebt, mit einem Link zur Microsoft-Supportseite.
- **Betroffene Server:** mit ihrer installierten und korrigierten Version.

Sind auf einem Server mehrere Kernel installiert, wird nur der **laufende Kernel** (`uname -r`) gescannt. Alte Kernelpakete lassen sich nicht aktualisieren, nur entfernen; sie zu scannen würde Schwachstellen offen halten, selbst nachdem ein neuer Kernel installiert ist und läuft. Ist ein neuer Kernel installiert, der Server aber noch nicht neu gestartet, bleiben die Schwachstellen des laufenden alten Kernels bis zum Neustart offen. Wurde der laufende Kernel nicht vom Paketmanager installiert (WSL, Container, eigene Kernel), werden alle Pakete gescannt.

Unter Ubuntu werden Kernel-Schwachstellen unter dem Quellpaket `linux` angezeigt und können in die Tausende gehen; das liegt an der Struktur der Sicherheitsdaten von Ubuntu. Der erste Scan kann daher einige Minuten dauern; spätere Scans nutzen den Cache.

Schlägt der Scan eines Servers fehl (z. B. ein OSV-Fehler) oder wird der zentrale Server während des Scans beendet (z. B. Speichermangel), kommt dieser Server in der Scan-Warteschlange hinter die anderen; wiederholt sich der Fehler, wartet der nächste Versuch, beginnend bei 10 Minuten und steigend bis 6 Stunden. So kann ein einzelner Server die Scans der anderen nicht aufhalten, und der zentrale Server läuft nicht nach jedem Neustart in denselben Scan. Die Karte **Letzter Scan** auf der Serverseite zeigt die Zahl der fehlgeschlagenen Scans in Folge und den nächsten Versuch; **Erneut scannen** reiht den Server ohne Wartezeit ein. Ein unterbrochener Scan wird zusätzlich gemeldet; ein erfolgreicher Scan setzt den Zähler zurück.

Die Schaltfläche **Korrektur anwenden** aktualisiert die Pakete auf jedem betroffenen Server, auf dem die korrigierte Version in den Repositorys verfügbar ist. Unter Debian, Ubuntu und Alpine werden Schwachstellen unter dem Namen des Quellpakets angezeigt (z. B. `openssl`); netio.patchman ermittelt die aus dieser Quelle gebauten Binärpakete (`libssl3`, `openssl`) automatisch.

### Bearbeitungsstatus

| Status | Bedeutung |
|---|---|
| Offen | Neu erkannt, wartet auf Bearbeitung |
| In Bearbeitung | Wird bearbeitet |
| Risiko akzeptiert | Bewertet, wird vorerst nicht behoben (Notiz erforderlich) |
| Fehlalarm | Geprüft, betrifft den Server nicht (Notiz erforderlich) |
| Behoben | Das Paket wurde aktualisiert; netio.patchman erkennt dies automatisch |

Befunde mit dem Status Risiko akzeptiert oder Fehlalarm bleiben bei Zählungen und Benachrichtigungen außen vor. Eine behobene Schwachstelle, die erneut erkannt wird, wird automatisch wieder geöffnet.

**Die Risikoakzeptanz ist befristet.** Wenn Sie einen Befund auf „Risiko akzeptiert“ setzen, wählen Sie **Akzeptiert für**: 30, 90, 180 oder 365 Tage. Administratoren legen die Obergrenze mit **Einstellungen → Sicherheit → Längste Risikoakzeptanz (Tage)** fest (Standard 365; 0 erlaubt eine unbefristete Akzeptanz). Die Frist endet am Ende des gewählten Tages (23:59). Zu diesem Zeitpunkt werden die Befunde wieder **Offen**, für jede CVE wird eine Benachrichtigung erstellt, eine Sammel-E-Mail wird gesendet, wenn E-Mail-Benachrichtigungen eingeschaltet sind, und das Prüfprotokoll hält den Vorgang fest. Befundlisten und Berichte zeigen das Enddatum und den Benutzer, der das Risiko akzeptiert hat.

### Risikoakzeptanz-Regeln

Die Seite **Risikoakzeptanz-Regeln** (Operatoren und Administratoren; für gruppenbeschränkte Benutzer nicht sichtbar) akzeptiert jeden offenen Befund, der zu einer Regel passt, oder markiert ihn als Fehlalarm, sodass wiederkehrende Entscheidungen nicht Befund für Befund getroffen werden müssen. Eine Regel hat:

| Feld | Beschreibung |
|---|---|
| CVE, Paket | Muster mit `*` und `?`, ohne Beachtung der Groß-/Kleinschreibung (z. B. `CVE-2024-*`, `linux-image-*`). Mindestens eines ist erforderlich; eine Regel, die auf alles passen würde, wird abgelehnt |
| Hostgruppe | Nur die Server dieser Gruppe (leer: alle Server) |
| Höchster Schweregrad | Nur Befunde bis zu diesem Schweregrad; Befunde ohne Bewertung passen nur zu Regeln für jeden Schweregrad |
| Status | Risiko akzeptiert oder Fehlalarm |
| Akzeptiert für | Die Laufzeit der Regel (wie bei einer einzelnen Akzeptanz); endet sie, übernimmt die Regel keine neuen Befunde mehr, und die von ihr akzeptierten Risiken werden wieder geöffnet |
| Begründung | Erforderlich; wird bei den Befunden wie eine manuelle Notiz angezeigt |

Aktiv ausgenutzte Schwachstellen (CISA KEV) bleiben außen vor, sofern **Auch aktiv ausgenutzte Schwachstellen (CISA KEV) einschließen** nicht angehakt ist. Eine Regel übernimmt nur **offene Befunde, die niemand von Hand geändert hat**; eine spätere manuelle Änderung löst den Befund von der Regel. Neue Befunde aus Scans werden markiert, bevor Benachrichtigungen gesendet werden, sodass eine Regel auch sie stummschaltet. **Pausieren** beendet die Übernahme neuer Befunde und behält die markierten; **Löschen** öffnet die Befunde, die die Regel hält, wieder. Anlegen, Pausieren und Löschen von Regeln wird im Prüfprotokoll festgehalten.

### Behebungsfristen (SLA) und EPSS

Legen Sie unter **Einstellungen → Behebungsfristen** die Anzahl der Tage für jeden Schweregrad fest (Standard: kritisch 15, hoch 30, mittel 90, niedrig 180; 0 = kein Ziel). Die Frist zählt ab der ersten Erkennung eines Befunds.

- Befundlisten zeigen eine Spalte **Frist** und bei überfälligen Befunden die Kennzeichnung **Überfällig**; der Filter **Überfällig** listet nur diese.
- Das Dashboard hat eine Karte **Überfällige Befunde**; Compliance-Berichte haben einen Abschnitt **SLA für Sicherheitsupdates**.
- Werden Befunde überfällig, wird eine einzige Sammelbenachrichtigung erstellt und, falls eingeschaltet, eine E-Mail gesendet. Jeder Befund wird einmal gemeldet.

**EPSS** (FIRST Exploit Prediction Scoring System) ist die Wahrscheinlichkeit, dass eine Schwachstelle in den nächsten 30 Tagen ausgenutzt wird; sie wird täglich aktualisiert. Die Schwachstellenliste hat eine EPSS-Spalte; die Sortierung **Nach Ausnutzungswahrscheinlichkeit (KEV, EPSS)** zeigt zuerst aktiv ausgenutzte Schwachstellen, dann solche mit hohem EPSS. Für die Entscheidung, was zuerst behoben werden soll, ist sie ein besserer Anhaltspunkt als CVSS.

## Compliance & Audit

Die Berichte, die Organisationen für Audits benötigen, kommen von einer Stelle: der Gruppe **Compliance & Audit** in der Seitenleiste. Es gibt keine eigenen Menüs oder Berichtssysteme je Rahmenwerk; es gibt eine Berichts-Engine, ein gemeinsames Nachweisarchiv und eine eigene Kontrollbewertung für jedes Rahmenwerk.

| Bereich | Inhalt |
|---|---|
| **Übersicht** | Letzte Berichte und ihre Kontrollergebnisse, Größe des Nachweisarchivs, das Datum, an dem die Nachweiserfassung begann |
| **Compliance-Berichte** | Berichte erstellen, Versionen, Prüfungen, Festschreiben, Export als PDF / CSV / JSON |
| **Audit-Nachweise** | Das gemeinsame Nachweisarchiv: Suche, Details, Hashes, die von einem Eintrag gestützten Kontrollen; manuelle Nachweise hinzufügen |
| **Audit-Verlauf** | Berichtsversionen, das Prüfprotokoll der Benutzer (Administratoren), die Integritätsprüfung der Nachweiskette |
| **Compliance-Richtlinien** | Aktivierte Rahmenwerke, Schwellenwerte der automatischen Prüfungen, Anwendbarkeit der Kontrollen, Server-Standards |

> Berichte beruhen auf technischen Nachweisen, die automatisch erfasst werden. Sie sind weder eine Zertifizierung noch eine Konformitätserklärung. Die Verwendung derselben Nachweise in mehreren Rahmenwerken bedeutet nicht, dass alle deren Anforderungen erfüllt sind; Bewertung und Entscheidung liegen beim Auditor. Dieser Hinweis erscheint in jedem Bericht und jedem Export.

### Bewertungsrahmenwerke

Wählen Sie beim Erstellen eines Berichts eines oder mehrere der folgenden Rahmenwerke. Kontroll-IDs und Beschreibungen stammen von netio.patchman selbst; kein Text einer Norm wird kopiert. Die Kataloge sind versioniert (z. B. `isms@1`); ein Bericht behält die Katalogversion, mit der er erstellt wurde.

| Rahmenwerk | Umfang | Kontrollen |
|---|---|---|
| Audits des Informationssicherheitsmanagements (`isms`) | Asset-Inventar, Schwachstellenmanagement, Konfiguration, Änderungen, Protokollierung, Überwachung, Datensicherung, Zugriff, Lebenszyklus, Risikobehandlung, Richtlinien | 12 |
| Audits zum IT-Basisschutz (`baseline`) | Patch- und Änderungsmanagement; eigene Kontrollen für Linux-Server, Windows-Server und Windows-Clients; Protokollierung, Datensicherung, Identitätsmanagement | 12 |
| Bewertungen des IT-Service-Managements (`itsm`) | Change Enablement, Release und Deployment, Konfigurations- und Asset-Management, Überwachung, Service-Level | 8 |
| Allgemeine Sicherheit & Patch-Compliance (`general`) | Grundlegende Sicherheits- und Update-Kontrollen mit messbaren Zielen | 12 |

Werden mehrere Rahmenwerke gewählt, werden Nachweise und Prüfungen einmal berechnet, jedes Rahmenwerk wird getrennt mit seinen eigenen Kontrollen bewertet, und das Ergebnis ist ein einziger Bericht.

### Das Nachweisarchiv

Nachweise werden, während der Server läuft, jede Minute aus vorhandenen Datensätzen erfasst; nichts wird eigens für ein Rahmenwerk erfasst:

| Nachweisart | Quelle |
|---|---|
| Update-Auftrag | Abgeschlossene Paketupdates und Rücksetzungen (Linux-Pakete und Windows-KBs): Ergebnis, verbleibende Pakete, wer ihn gestartet hat (Benutzer, Zeitplan, gestaffeltes Update, automatisch), Freigabe der Vorschau |
| Änderungsauftrag | Neustarts, Dienstneustarts, Agentenupdates, Vorschauen, Zustandsprüfungen |
| Behobene Schwachstelle | CVE, Paket, Schweregrad, Zeitpunkt der Erkennung und Behebung, innerhalb der SLA oder nicht, KEV oder nicht |
| Audit-Eintrag | Benutzer- und Systemaktionen |
| Abweichung vom Standard | Abweichungen von Server-Standards bei ihrer ersten Erkennung |
| Datensicherung | Erfolgreiche und fehlgeschlagene Sicherungen |
| Tagesinventar | Am Ende jedes UTC-Tages der Hash der Serverzustände dieses Tages |
| Manueller Nachweis | Ein von einem Benutzer hinzugefügter Dokumentdatensatz (Titel, Datum, Ablageort, zugeordnete Kontrollen) |

Zusätzlich wird der tägliche Zustand jedes Servers gespeichert: Plattform, Betriebssystem, Agentenversion, letzte Verbindung, ausstehende Updates, offene Befunde nach Schweregrad, KEV- und SLA-Status, Neustart, Supportstatus des Betriebssystems und Überwachung. So lässt sich ein 12-monatiger Prüfungszeitraum auch dann berichten, wenn Aufträge und behobene Befunde durch die Aufbewahrungsfrist (Standard 90 Tage) bereits entfernt wurden.

- Einträge ändern sich nie. Der SHA-256-Hash jedes Eintrags umfasst seinen Inhalt und den Hash des vorherigen Eintrags (eine Hash-Kette); wird ein Eintrag geändert oder entfernt, zeigt **Audit-Verlauf → Nachweisintegrität** das an.
- Die Aufbewahrung der Nachweise ist unabhängig von den Betriebsdaten (Standard 1095 Tage, mindestens 400). Nachweise, die von festgeschriebenen Berichtsversionen verwendet werden, werden nie entfernt.
- Beim ersten Lauf werden ältere, noch vorhandene Datensätze ebenfalls übernommen; sie sind als **Rückwirkend** gekennzeichnet. Begann die Nachweiserfassung nach dem Beginn des Zeitraums, weist der Bericht in einer Warnung darauf hin.
- **Manueller Nachweis** ist für Nachweise gedacht, die sich nicht automatisch erfassen lassen, etwa Richtlinien- oder Prozessdokumente. Gespeichert wird nicht das Dokument selbst, sondern sein Titel, Datum, Ablageort (Nummer im Dokumentenmanagement, Adresse) und die zugeordneten Kontrollen.
- Für jeden Server wird die Plattform bestimmt: Linux, Windows Server, Windows 10, Windows 11.

### Bericht erstellen und Aufbau

**Compliance-Berichte → Neuer Bericht**: Wählen Sie einen Titel, Rahmenwerke, den Prüfungszeitraum (letzte 30/90 Tage, letztes Quartal, letzte 12 Monate, letztes Kalenderjahr oder ein benutzerdefinierter Zeitraum von bis zu 731 Tagen), den Umfang (alle Server oder eine Gruppe) und optional Plattformen. Die Abschnitte des Berichts:

1. Management-Zusammenfassung (Kontrollergebnisse je Rahmenwerk, Warnungen)
2. Umfang und Bewertungszeitraum
3. Inventar der verwalteten Systeme
4. Update-Status Linux und Windows (je Plattform)
5. Schwachstellenmanagement (offene Befunde zu Beginn und am Ende des Zeitraums, behobene Befunde, mittlere Behebungsdauer, offene KEVs)
6. Patch-Compliance
7. SLA für Sicherheitsupdates
8. Systeme ohne Support
9. Änderungsmanagement (nach Art und Herkunft, Freigaben von Vorschauen)
10. Audit-Protokolle und der Zustand der Nachweiskette
11. Kontrollbewertungen je Rahmenwerk und die gemeinsamen Prüfungen
12. Erfasste technische Nachweise (ID, Art, Hash, zugeordnete Kontrollen)
13. Fehlende Nachweise und Empfehlungen

Das **automatische Ergebnis** einer Kontrolle wird nur aus ihren primären Prüfungen berechnet; unterstützende Prüfungen liefern zusätzliche Nachweise, verbessern das Ergebnis aber nie:

| Ergebnis | Bedeutung |
|---|---|
| Nachweis ausreichend | Die Nachweise des Zeitraums stützen die Kontrolle |
| Teilweise | Nachweise sind vorhanden, mit Werten unter den Schwellenwerten oder fehlenden Aspekten |
| Abweichung | Die Nachweise zeigen eine Abweichung (z. B. überfällige Schwachstellen, ein System ohne Support, ein Administrator ohne MFA) |
| Nachweis fehlt | Keine Nachweise für den Zeitraum |
| Manueller Nachweis nötig / vorhanden | Nur ein Dokument kann die Kontrolle stützen; auch wenn eines angehängt ist, braucht es eine Prüfung |
| Nicht anwendbar | Ausgeschlossen (mit Begründung) oder kein Server dieser Plattform im Umfang |

Beispiel: Ein erfolgreich installiertes Windows-Sicherheitsupdate ist ein einziger Nachweiseintrag und erscheint im selben Bericht unter Schwachstellenmanagement (`ISMS-02`), Patch- und Änderungsmanagement (`BASE-01`), Change Enablement (`ITSM-01`) und Erfolg von Update-Aufträgen (`GEN-04`), jeweils mit eigener Relevanz (primär oder unterstützend).

### Versionen, Prüfungen und Exporte

- Jede Erzeugung legt eine neue **Version** an; frühere Versionen bleiben unverändert erhalten. **Neue Version erzeugen** bewertet mit den aktuellen Nachweisen neu. Bei einer großen Flotte oder einem langen Zeitraum kann das eine Weile dauern: Ist die Version nicht innerhalb von etwa 20 Sekunden fertig, wird sie im Hintergrund fertiggestellt, und die Berichtsliste zeigt sie als **Wird erzeugt…**, bis sie erscheint (Seite neu laden). Je Bericht läuft immer nur eine Erzeugung; schlägt eine fehl, zeigt die Liste **Fehlgeschlagen** mit **Erneut versuchen**, und die Details stehen im Serverprotokoll.
- Administratoren erfassen für jede Kontrolle eine **manuelle Prüfung** (geprüft, akzeptiert / geprüft, Lücke gefunden, dazu eine Notiz). Die Prüfung wird neben dem automatischen Ergebnis gespeichert und ändert es nicht. Prüfungen von Kontrollen, deren automatisches Ergebnis sich nicht geändert hat, werden in die neue Version übernommen.
- **Version festschreiben** friert die Version und ihre Prüfungen ein; eine festgeschriebene Version kann sich nicht mehr ändern, und ein Bericht mit einer festgeschriebenen Version kann nicht gelöscht werden. Eine festgeschriebene Version trägt einen eigenen SHA-256-Hash über ihren Inhalt und ihre Prüfungen.
- Exporte werden aus der gespeicherten Version erstellt, nie neu berechnet: Dieselbe Version ergibt immer denselben Inhalt.
  - **PDF**: auf dem Server erzeugt (eingebettete Schrift, lateinische, türkische und kyrillische Buchstaben); der Hash der Version steht in der Fußzeile.
  - **CSV**: ein ZIP mit den Dateien `summary`, `controls`, `checks`, `gaps`, `assets`, `evidence`.
  - **JSON**: der Inhalt, die Prüfungen und alle Nachweise mit Hashes (`netio.patchman/compliance-export/v1`).
- Exporte werden ins Prüfprotokoll geschrieben. Nur Administratoren sehen Details des Prüfprotokolls; in Exporten durch andere Rollen sind die Personen- und Detailfelder dieser Einträge ausgeblendet.

### Compliance-Richtlinien

- **Rahmenwerke und Schwellenwerte**: die beim Erstellen eines Berichts angebotenen Rahmenwerke; Erreichbarkeit der Agenten (Windows-10/11-Clients, die oft ausgeschaltet sind, haben einen eigenen, niedrigeren Schwellenwert, Standard 70 %) und Abdeckung der Überwachung, Fehlerquote der Updates, Anteil aktueller Server, Anteil der innerhalb der SLA behobenen Befunde, längster ausstehender Neustart und die Aufbewahrung der Nachweise. Schwellenwerte gelten für neu erzeugte Versionen.
- SLA-Fristen, die Frist der Risikoakzeptanz, MFA-Pflicht, Freigabe von Vorschauen sowie Sicherungs- und Überwachungseinstellungen werden an einer Stelle auf ihren eigenen Seiten gepflegt; hier werden sie mit Links angezeigt.
- **Anwendbarkeit der Kontrollen**: Schließen Sie eine Kontrolle, die für Ihre Organisation nicht gilt, mit einer Begründung aus; die Begründung erscheint in Berichten neben der Kontrolle.
- **Server-Standards** befinden sich ebenfalls in diesem Bereich (siehe nächstes Kapitel).

### Berechtigungen

Alle Rollen sehen und exportieren Berichte und Nachweise. Berichte und neue Versionen erstellen sowie manuelle Nachweise hinzufügen können Operatoren und Administratoren; Prüfungen, Festschreiben, Löschen und Richtlinienänderungen sind Administratoren vorbehalten. Benutzer mit gruppenbasiertem Zugriff erstellen und sehen nur Berichte für eine ihrer Gruppen und sehen nur die Nachweise ihrer eigenen Server.

API: `/api/v1/compliance/reports`, `/api/v1/compliance/reports/{id}/versions/{n}`, `/api/v1/compliance/evidence` (siehe [api.en.md](api.en.md), Englisch).

## Sicherheitswert

Jeder Server erhält einen Sicherheitswert von 0 bis 100 (höher ist besser). Er wird alle 15 Minuten neu berechnet, und sein täglicher Verlauf wird gespeichert. Folgende Abzüge werden von 100 abgezogen:

| Kriterium | Standard |
|---|---|
| Offene CVE: kritisch / hoch / mittel / niedrig / unbekannt | 10 / 5 / 2 / 0,5 / 1 |
| CVE im KEV-Katalog | 25 |
| EPSS-Wahrscheinlichkeit | 20 × EPSS (z. B. EPSS 0,5 → 10) |
| Behebungsfrist (SLA) überschritten | 12 |
| Obergrenze für Schwachstellen | 70 |
| Betriebssystem ohne Support / Support endet bald | 25 / 5 |
| Software ohne Support (außer Software, die die Distribution pflegt) | 5 je Produkt, höchstens 15 |
| Sicherheitsupdate ohne Bezug zu einer Schwachstelle | 1 je Update, höchstens 10 |

- **Eine CVE zählt nur einmal.** Selbst wenn eine CVE gleichzeitig kritisch, im KEV-Katalog und überfällig ist, gilt nur der Abzug des höchsten Kriteriums. Dieselbe CVE in mehreren Paketen wird einmal abgezogen. Akzeptierte Risiken und Fehlalarme zählen nicht.
- Sicherheitsupdates werden nur abgezogen, wenn sie zu keinem Schwachstellenbefund passen, damit dasselbe Problem nicht doppelt bestraft wird.
- Klicken Sie in der Serverliste auf den Wert, um zu sehen, welches Kriterium wie viele Punkte abgezogen hat, und den Verlauf des Werts der letzten 90 Tage. Die Liste lässt sich nach Wert sortieren und filtern, z. B. „Wert unter 60“. Das Dashboard zeigt den Durchschnitt und den niedrigsten Wert der Flotte, die Seite Servergruppen den Durchschnitt jeder Gruppe.
- Die Gewichte werden unter **Einstellungen → Gewichtung des Sicherheitswerts** geändert (nur Administratoren). Ist auf derselben Seite ein Schwellenwert gesetzt, wird für Server, deren Wert darunter fällt, eine Benachrichtigung gesendet. Steigt der Wert über die Schwelle und fällt dann erneut, wird erneut gemeldet.
- API: `/api/v1/hosts/{id}/score`; Prometheus: `netio_patchman_security_score`.

## Server-Standards und Abweichungen

Unter **Compliance & Audit → Compliance-Richtlinien → Server-Standards** werden Regeln für alle Server oder eine Gruppe definiert (nur Administratoren definieren Regeln; alle Rollen sehen den Abweichungsbericht). Beispiel: „Auf Webservern muss PHP 8.2 oder 8.3 sein, telnetd darf nicht installiert sein, nginx muss laufen.“

| Regel | Bedeutung |
|---|---|
| Muss installiert sein | Die Software oder das Paket muss installiert sein |
| Darf nicht installiert sein | Die Software oder das Paket darf nicht installiert sein |
| Erlaubte Versionszweige | Der Versionszweig der Software muss einer aus der Liste sein (z. B. `8.2, 8.3`) |
| Minimale Paketversion | Die Paketversion muss mindestens diese sein |
| Dienst muss laufen | Der Dienst der Software muss laufen |

- Gegenstand einer Regel ist eine **Software** (ein Produkt des Software-Inventars, z. B. `nginx`) oder ein exakter **Paketname**.
- **Minimale Paketversion** wird mit der eigenen Versionsnummer der Distribution verglichen (z. B. `1.22.1-9+deb12u1`), sodass zurückportierte Sicherheitskorrekturen keine falschen Abweichungen erzeugen. Upstream-Versionsnummern werden nicht verglichen.
- Abweichungen werden bei jedem Speichern und alle 15 Minuten neu bewertet. Wird eine neue Abweichung zum ersten Mal festgestellt, wird eine Benachrichtigung gesendet. Behobene Abweichungen verschwinden von selbst aus der Liste.
- Der Reiter **Abweichungen** zeigt für jede Abweichung den Server, die Regel, was gefunden wurde und wann sie zum ersten Mal festgestellt wurde. Kann ein ausstehendes Update die Abweichung beheben, wird es als Vorschlag angezeigt (z. B. „php8.1-common aktualisieren“). Der Reiter Software einer Serverseite listet die Abweichungen dieses Servers.
- Abweichungen sind Compliance-Befunde, keine Schwachstellen; sie wirken sich nicht auf den Sicherheitswert aus. API: `/api/v1/drift`.

## Pakete

- **Ausstehende Updates:** Updates auf allen Servern, nach Paket gruppiert. **Auf allen Servern aktualisieren** aktualisiert ein Paket überall; **Alle Sicherheitsupdates installieren** startet Sicherheitsupdates auf jedem Server.
- **Paketdetails:** Klicken Sie auf einen Paketnamen, um die Server aufzulisten, die auf sein Update warten. Haken Sie Server an und verwenden Sie **Auf ausgewählten Servern aktualisieren**, um das Paket nur dort zu aktualisieren (zum Beispiel zuerst auf Testservern).
- **Installiertes Paket suchen:** Finden Sie heraus, auf welchem Server ein Paket in welcher Version installiert ist.

## Software-Inventar

Die Seite **Software-Inventar** zeigt die erkannte Software auf den Servern; derzeit werden 399 Produkte erkannt. Paketnamen werden Produktnamen zugeordnet (z. B. `nginx-core` → Nginx, `php8.2-fpm` → PHP-FPM 8.2, `ea-php82` → PHP 8.2, `openjdk-17-jre-headless` → Java 17). Erkannt werden Paketnamen von Debian/Ubuntu, der Red-Hat-Familie, SUSE und Alpine sowie die Namen der unter Windows installierten Programme. Pakete von cPanel EasyApache (`ea-php*`, `ea-apache24`, `ea-nginx`) und CloudLinux PHP Selector (`alt-php*`) werden ebenfalls ihren Produkten zugeordnet.

| Kategorie | Beispielprodukte |
|---|---|
| Laufzeitumgebung | Python, PyPy, Java (OpenJDK, Temurin, Corretto, Zulu, Oracle), GraalVM, Node.js, Deno, Bun, PHP, PHP-FPM, Ruby, JRuby, Go, .NET, .NET SDK, Mono, Perl, Rust, Erlang, Elixir, Lua, R, Swift |
| Webserver / Proxy | Apache, Nginx, NGINX Unit, OpenResty, Caddy, Traefik, HAProxy, Envoy, Varnish, Squid, lighttpd, LiteSpeed, OpenLiteSpeed, Cherokee, H2O, Apache Traffic Server, Tengine, IIS, Tinyproxy, 3proxy, Privoxy |
| Anwendungsserver | Tomcat, TomEE, WildFly, JBoss EAP, Jetty, GlassFish, Gunicorn, uWSGI, Uvicorn, Daphne, Puma, Unicorn, Passenger, FrankenPHP |
| Datenbank und Cache | MySQL, MariaDB, Percona Server, PostgreSQL, TimescaleDB, SQLite, SQL Server, Oracle Database, Firebird, CockroachDB, MongoDB, CouchDB, Couchbase, RethinkDB, RavenDB, ArangoDB, FerretDB, ScyllaDB, Cassandra, HBase, ClickHouse, InfluxDB, VictoriaMetrics, OpenTSDB, FoundationDB, Aerospike, Tarantool, Redis, Valkey, KeyDB, Dragonfly, Memcached, Hazelcast |
| Message Queue | RabbitMQ, Kafka, ActiveMQ, NATS, EMQX, VerneMQ, Mosquitto, Redpanda, Celery, Gearman, Beanstalkd, NSQ |
| Suche, Protokollierung und Überwachung | Elasticsearch, OpenSearch, Solr, Sphinx, Meilisearch, Typesense, Graylog, Loki, Fluentd, Fluent Bit, Logstash, Vector, Filebeat, Metricbeat, OpenTelemetry Collector, Jaeger, Kibana, Zabbix, Prometheus und seine Exporter, Alertmanager, Grafana, Alloy, Tempo, Mimir, Icinga 2, Checkmk Agent, Centreon, Nagios, Netdata, Sensu, Telegraf, collectd, Munin, Monit, Thanos |
| E-Mail | Postfix, Exim, Sendmail, OpenSMTPD, Dovecot, Courier, Cyrus IMAP, Rspamd, SpamAssassin, Amavis, ClamAV, OpenDKIM, OpenDMARC, Mailman, Roundcube, SOGo, MailScanner, Exchange |
| DNS und Netzwerk | BIND, Unbound, PowerDNS, Knot DNS, Knot Resolver, NSD, CoreDNS, dnsmasq, Kea, ISC DHCP, FRR, BIRD, OpenBGPD, Quagga, Open vSwitch, Keepalived, Corosync, Pacemaker, IPVS |
| VPN und Fernzugriff | OpenVPN, WireGuard, strongSwan, Tailscale, Headscale, ZeroTier, Nebula, SoftEther, OpenSSH, Dropbear |
| Identität | OpenLDAP, 389 Directory Server, FreeIPA, MIT- und Heimdal-Kerberos, Keycloak, Authelia, Kanidm, SSSD, FreeRADIUS |
| Sicherheit | Fail2ban, CrowdSec, ClamAV, maldet, OSSEC, Wazuh, AIDE, Tripwire, Lynis, RKHunter, chkrootkit, Suricata, Snort, Zeek, ModSecurity, OWASP CRS, SELinux, AppArmor, nftables, iptables, firewalld, UFW, Shorewall, CSF, Imunify360, ImunifyAV, OpenSCAP, auditd, YARA, Falco, KernelCare, Certbot, OpenSSL, GnuPG |
| Container und Virtualisierung | Docker, Docker Compose, containerd, CRI-O, Podman, Buildah, Skopeo, runc, crun, LXC, LXD, Incus, Kubernetes, minikube, Helm, QEMU/KVM, libvirt, Proxmox VE, OpenNebula, oVirt, Xen, VirtualBox, Nomad |
| Speicher und Datensicherung | Ceph, GlusterFS, MooseFS, MinIO, DRBD, OpenZFS, Btrfs, LVM2, mdadm, multipath, Samba, NFS, iSCSI, Bacula, Bareos, BorgBackup, Restic, Duplicity, Duplicati, UrBackup, Amanda, Kopia, rsnapshot, rsync, Rclone, Veeam, Proxmox Backup Server, ReaR, pgBackRest, XtraBackup, Mariabackup, Barman, JetBackup |
| CI/CD und Automatisierung | Jenkins, GitLab, GitLab Runner, Gitea, Forgejo, Woodpecker, Buildbot, Ansible, Puppet, Chef, Salt, CFEngine, Terraform, OpenTofu, Packer, Vagrant, Rundeck, Semaphore, Artifactory |
| Hosting-Panel | cPanel & WHM, Plesk, DirectAdmin, Webmin, Virtualmin, ISPConfig, HestiaCP, CloudPanel, Froxlor, VestaCP, Cockpit, CageFS, LVE Manager, MySQL Governor |
| Web- und Unternehmensanwendungen (als Pakete installiert) | WordPress, MediaWiki, phpMyAdmin, Adminer, phpBB, Redmine, Matomo, Odoo, Zammad, GLPI, Mattermost, Matrix Synapse, ONLYOFFICE, Collabora Online, OpenProject |
| Systemwerkzeuge | systemd, D-Bus, Polkit, chrony, NTPsec, rsyslog, syslog-ng, logrotate, TuneD, smartmontools, sysstat, iproute2, tcpdump, TShark, nmap, sudo, coreutils und Ähnliche |

Die Kategorie Systemwerkzeuge zeigt auch Basispakete, die auf jedem Server installiert sind, und kann die Liste lang machen; blenden Sie sie mit dem Kategoriefilter aus.

Außerhalb des Paketmanagers installierte Produkte erkennt der Agent selbst; sie werden als **Vom Agenten erkannt** angezeigt:
- **Linux:** cPanel (`/usr/local/cpanel/version`), Plesk (`/usr/local/psa/version`), LiteSpeed/OpenLiteSpeed (`/usr/local/lsws/VERSION`), DirectAdmin (die Versionsausgabe seines Programms), CSF (`/etc/csf/version.txt`), maldet und ISPConfig.
- **Windows:** Der Patchstand von IIS- und SQL-Server-Instanzen wird aus der Registry gelesen.

Diese Erkennung erfordert Agent 1.0.2 oder neuer.

Software, die aus einem Tarball, in Containern oder mit dem Paketmanager einer Programmiersprache installiert wurde, erscheint nicht im Paketinventar. Nicht erkannt werden zum Beispiel pro Website installierte WordPress-, Joomla-, Drupal-, Magento-, Nextcloud-, Laravel- oder Django-Anwendungen oder Komponenten innerhalb von Kubernetes wie Argo CD oder Longhorn. Eine Erkennung auf Anwendungsebene, die Webverzeichnisse durchsucht, kann später hinzukommen.

- **Software:** auf welchen Servern jedes Produkt installiert ist und in welchem Versionszweig. Die Produktseite zeigt Paket, Version und Dienststatus je Server.
- **Installiert und laufend:** Der Agent sendet auch seine Dienstliste (systemd, OpenRC, Windows-Dienste). Software, die installiert ist, deren Dienst aber nicht läuft, wird gesondert gekennzeichnet. Dienstdaten kommen nur von Agenten ab Version 1.0.0.
- **Schwachstellen und EOL:** Produktzeilen zeigen die offenen Befunde in den Paketen der Software und ihren Supportstatus.
- **Server vergleichen:** Software und Versionszweige zweier Server nebeneinander. Zeilen, die nur auf einem der beiden vorhanden sind oder unterschiedliche Versionen haben, werden markiert.
- **Änderungsverlauf:** installierte, entfernte und geänderte Software mit Datum, Server, alter und neuer Version. Benachrichtigungen zu diesen Änderungen lassen sich unter **Einstellungen → Software-Inventar** ein- und ausschalten.

### Supportende (EOL)

Der Reiter **Supportende (EOL)** des Software-Inventars zeigt den Supportkalender von Betriebssystemen und erkannter Software: unterstützt, Support endet bald, kein Support und unbekannt.

- Die Kalender werden einmal täglich von [endoflife.date](https://endoflife.date) aktualisiert. In Installationen ohne Internetzugang wird der mit dem Produkt ausgelieferte integrierte Kalender verwendet (`PATCHMAN_EOL_URL=off`).
- Distributionen wie Ubuntu, Debian und die RHEL-Familie pflegen die von ihnen paketierte Software (z. B. das PHP oder Python der Distribution) auch nach dem Ende des Upstream-Supports mit Sicherheitsupdates weiter. Solche Installationen werden als **Von der Distribution gepflegt** gekennzeichnet und bleiben bei EOL-Benachrichtigungen und dem Sicherheitswert außen vor.
- Die Vorwarnzeit (Standard 90 Tage) wird mit **Einstellungen → Vorwarnung (Tage)** im Abschnitt „Inventar und EOL“ geändert. Für jede Version, deren Support endet oder geendet hat, wird eine Benachrichtigung gesendet.
- Die Seite lässt sich nach Status, Art und Gruppe filtern. API: `/api/v1/eol`.

## Geplante Updates

Um Updates an bestimmten Tagen und zu bestimmten Uhrzeiten innerhalb eines Wartungsfensters automatisch zu installieren, legen Sie auf der Seite **Geplante Updates** eine Regel an (nur Administratoren). Beispiel: „Jeden Sonntag um 03:00 Sicherheitsupdates auf Ubuntu-Servern installieren, Wartungsfenster 2 Stunden.“

| Feld | Beschreibung |
|---|---|
| Aktion | Sicherheitsupdates oder alle Updates |
| Tage, Startzeit | Die Tage und die Uhrzeit, zu denen die Regel läuft (`PATCHMAN_TIMEZONE`, Standard Europe/Istanbul) |
| Wartungsfenster | Wie lange ein Agent den Auftrag abholen darf (15 Minuten – 24 Stunden) |
| Geltungsbereich | Alle Server, ein Betriebssystem (z. B. `ubuntu` oder `windows`), eine Gruppe oder ausgewählte Server |

So funktioniert es:

- Zur Startzeit wird für jeden Server im Geltungsbereich, der ausstehende Updates der passenden Art hat, ein Auftrag angelegt. Aktuelle Server erhalten keinen Auftrag.
- Server mit ausgeschalteten Remote-Updates und Server mit einem ausstehenden Auftrag derselben Art werden übersprungen.
- Verbindet sich ein Agent nicht innerhalb des Wartungsfensters, wird der Auftrag nicht ausgeführt und als **Abgelaufen** markiert. So wird ein ausgeschalteter Server nicht während der Arbeitszeit aktualisiert, wenn er wieder hochfährt. Ein Auftrag, der innerhalb des Fensters begonnen hat, wird zu Ende geführt, auch wenn das Fenster schließt.
- Ist der zentrale Server während des gesamten Wartungsfensters nicht in Betrieb, wird dieser Lauf übersprungen und eine Warnbenachrichtigung erstellt.
- Jeder Lauf erzeugt eine einzige Sammelbenachrichtigung. Erfolgreiche Aufträge erzeugen keine weiteren Benachrichtigungen; fehlgeschlagene Aufträge werden wie üblich gemeldet und per E-Mail mitgeteilt.
- **Jetzt ausführen** führt die Regel sofort aus (das Wartungsfenster beginnt dann); der normale Zeitplan ändert sich nicht.
- Wird ein Zeitplan gelöscht, werden seine noch nicht an Agenten gesendeten Aufträge abgebrochen; der Verlauf abgeschlossener Aufträge bleibt erhalten.

**Freigabe:** Ist **Für jedes Wartungsfenster eine Freigabe verlangen** angehakt, beginnt ein Fenster nicht von selbst. Ein Operator oder Administrator gibt das nächste Fenster mit **Fenster freigeben** auf der Seite des Zeitplans frei, im Voraus oder während das Fenster offen ist; die Aufträge werden dann sofort angelegt und laufen am Ende des Fensters ab. Beginnt ein Fenster ohne Freigabe, wird einmalig eine Benachrichtigung „wartet auf Freigabe“ erstellt; ein Fenster, das ohne Freigabe endet, wird übersprungen und gemeldet, und das nächste wartet wieder. Eine Änderung des Zeitplans zieht eine Freigabe zurück (der Freigebende hat die alte Definition gesehen). Freigaben werden mit dem Freigebenden im Prüfprotokoll festgehalten; die Liste der Zeitpläne zeigt „Wartet auf Freigabe“.

Geplante Updates starten Server nicht neu, sofern **Server innerhalb des Wartungsfensters neu starten, wenn das Update es erfordert** nicht angehakt ist. Bei eingeschalteter Option startet der Server eine Minute später neu, wenn der Update-Auftrag erfolgreich (oder teilweise erfolgreich) abgeschlossen wurde, der Server meldet, dass er einen Neustart braucht, und das Wartungsfenster noch offen ist; höchstens einmal je Update-Auftrag. Bei ausgeschalteter Option planen Sie Neustarts nach Kernel-Updates mit der Schaltfläche **Neu starten** auf der Serverseite oder auf Ihre eigene Weise; Server, die einen Neustart brauchen, tragen die Kennzeichnung „Neustart erforderlich“. Die Zeitpläne, die einen Server abdecken, werden in seinem Reiter **Systeminformationen** aufgeführt.

## Update-Aufträge

Jede aus dem Panel oder von einem Zeitplan gestartete Aktion ist ein Auftrag. Aufträge laufen, wenn sich der Agent das nächste Mal verbindet (standardmäßig innerhalb einer Minute). Die Auftragsseite zeigt die Befehlsausgabe, den Exit-Code und die Zeiten. Noch nicht an einen Agenten gesendete Aufträge können abgebrochen werden. Meldet der Agent nicht innerhalb von 3 Stunden ein Ergebnis, wird der Auftrag mit „Zeitüberschreitung“ markiert. Bei Aufträgen, die ein Zeitplan erstellt hat, zeigt die Spalte „Gestartet von“ den Namen des Zeitplans.

Agenten öffnen auf den Servern keine Ports. Sie verbinden sich in regelmäßigen Abständen per HTTPS mit dem zentralen Server, holen ausstehende Aufträge ab und melden Ergebnisse. Verwaltete Server brauchen daher keinen eingehenden Zugriff; der Agent muss nur den zentralen Server erreichen.

Ist ein Auftrag abgeschlossen, sendet der Agent sofort sein Inventar, und der Sicherheitsscan wird aktualisiert.

### Ergebnisprüfung

Dass ein Paketmanager ohne Fehler endet, bedeutet nicht, dass die Pakete aktualisiert wurden. apt zum Beispiel überspringt nicht installierte oder gesperrte Pakete, gibt eine Warnung aus und meldet trotzdem Erfolg. Deshalb führt der Agent bei jedem Update-Auftrag folgende Schritte aus:

1. Er aktualisiert die Paketlisten und nimmt die ausstehenden Updates als Ziele. Ausgewählte Pakete ohne ausstehendes Update werden übersprungen, und die Ausgabe vermerkt das.
2. Er führt den Update-Befehl aus.
3. Er prüft erneut, welche Ziele noch ausstehen.

Der Auftragsstatus richtet sich nach dieser Prüfung:

| Status | Bedeutung |
| --- | --- |
| Erfolgreich | Alle Zielpakete wurden aktualisiert (die Ausgabe meldet „Geprüft“). |
| Teilweise erfolgreich | Einige Pakete wurden aktualisiert, einige stehen noch aus. |
| Fehlgeschlagen | Der Befehl ist fehlgeschlagen, oder keines der Pakete wurde aktualisiert. |

Pakete, die nicht aktualisiert werden konnten, werden auf der Auftragsseite aufgeführt. **Verbleibende wiederholen** legt einen neuen Auftrag nur für diese Pakete an. Andere fehlgeschlagene Aufträge lassen sich mit **Wiederholen** erneut ausführen. Teilweise erfolgreiche und fehlgeschlagene Aufträge erzeugen Benachrichtigungen und, falls eingeschaltet, E-Mails. Der Agent wiederholt ein Update nicht von selbst: Die Ursache eines Fehlschlags (Abhängigkeitskonflikte, gesperrte Pakete, Repository-Fehler) erfordert meist eine manuelle Korrektur. Geplante Updates laufen im nächsten Wartungsfenster erneut.

Neue, noch nicht installierte Abhängigkeiten (etwa eine neue Kernelversion oder aufgeteilte Firmware-Pakete) werden in der Updateliste nicht angezeigt. Wird das Paket aktualisiert, das sie benötigt, installiert der Paketmanager sie selbst.

### Vorschau und Freigabe (Dry-Run)

Ein von einer Serverseite gestartetes Update läuft zuerst als **Vorschau**. Der Agent nutzt den Simulationsmodus des Paketmanagers: `apt-get -s`, `--assumeno` für `dnf`/`yum`, `zypper --dry-run`. Während der Vorschau ändert sich nichts. Die Auftragsseite listet die zu aktualisierenden, neu zu installierenden, zu entfernenden und herabzustufenden Pakete, die Downloadgröße und ob ein Neustart nötig sein wird. Würde etwas entfernt oder herabgestuft, zeigt die Seite zusätzlich eine Warnung. Das Update startet erst, nachdem **Freigeben und Update starten** geklickt wurde. Die Freigabe wird ins Prüfprotokoll geschrieben.

- Die Vorschaupflicht lässt sich mit **Einstellungen → Updates → Bei Updates von einer Serverseite zuerst eine Vorschau zeigen und erst nach Freigabe aktualisieren** abschalten (standardmäßig eingeschaltet).
- Geplante Updates, gestaffelte Updates und über die API gestartete Aufträge warten nicht auf eine Vorschau.
- Vorschauen erstellen nur Agenten, die die Funktion ankündigen (ab 1.0.0), und nur für APT, DNF, YUM, Zypper und apk. Windows Update hat keinen Simulationsmodus, daher startet das Update auf Windows-Servern und bei älteren Agenten direkt.
- Eine Vorschau, die auf Freigabe wartet, ändert nichts. Selbst wenn sich die Paketliste nach der Vorschau geändert hat, ermittelt der Agent die Ziele während des Updates erneut und prüft das Ergebnis.

### Zustandsprüfungen

Unter **Einstellungen → Zustandsprüfungen** (nur Administratoren) definieren Sie zusätzliche Prüfungen, die vor und nach Updates sowie im Überwachungsintervall laufen. Jede Prüfung gilt für alle Server, eine Gruppe oder einen einzelnen Server.

| Typ | Prüfung |
|---|---|
| HTTP/HTTPS | Antwortet die Adresse mit dem erwarteten Statuscode (optional mit dem erwarteten Text)? |
| TCP-Port | Wird die Verbindung angenommen? |
| Dienst | Läuft der Dienst (systemd, OpenRC, Windows-Dienste)? |
| CPU, Speicher und Platte | Liegen Last, Speicher- und Plattennutzung unter den angegebenen Grenzen? |
| Lokaler Befehl (health.d) | Endet das Skript im Ordner `health.d` des Servers mit 0? |

- Aus Sicherheitsgründen werden lokale Befehle nur über ihren Namen aufgerufen; das Panel kann dem Agenten keine Befehlszeile senden. Der Administrator des Servers legt das Skript in `/etc/netio-patchman/health.d/` ab. Unter Windows ist der Ordner `C:\ProgramData\netio-patchman\health.d\`, und es werden `.ps1`-, `.cmd`-, `.bat`- und `.exe`-Dateien akzeptiert. Datei und Ordner müssen root gehören und dürfen für Gruppe und andere nicht beschreibbar sein. Details in [installation.md](installation.md) (Englisch), Abschnitt 4.6.
- In einem Update-Auftrag laufen zuerst die Prüfungen. Schlägt eine fehl, wird das Update standardmäßig nicht ausgeführt, und der Auftrag gilt als fehlgeschlagen. Mit **Wenn eine Prüfung vor einem Update fehlschlägt → Trotzdem aktualisieren** läuft das Update dennoch.
- Nach dem Update laufen die Prüfungen erneut, sobald die eingestellte Verzögerung (Standard 15 Sekunden) verstrichen ist. Eine Prüfung, die vorher bestanden hat und danach fehlschlägt, wird als **Nach dem Update fehlerhaft** markiert; der Auftrag gilt als fehlgeschlagen, und eine Benachrichtigung wird gesendet.
- Die Ergebnisse erscheinen auf der Auftragsseite und im Reiter **Zustand** der Serverseite. **Jetzt prüfen** auf der Serverseite führt die Prüfungen ohne Update aus.

#### Ressourcenüberwachung

Agenten melden CPU, Speicher, Swap und die Nutzung aller lokalen Platten von selbst in regelmäßigen Abständen (Standard 5 Minuten). Dafür muss keine Prüfung definiert werden. Die CPU-Nutzung ist der Durchschnitt zwischen zwei Messungen; unter Linux wird auch die durchschnittliche Last (Load Average) angezeigt.

- **Serverseite:** Der Abschnitt **Ressourcennutzung** oben im Reiter **Zustand** zeigt:
  - Aktuelle Werte für CPU, Speicher, Swap und jede Platte, mit Balken.
  - Diagramme **Letzte 24 Stunden / Letzte 7 Tage / Letzte 30 Tage**: CPU, Speicher und die vollste Platte.
  - Den Zustand der eingebauten Grenzen.
- **Serverliste:** Die Spalte **Ressourcen** zeigt für jeden Server die aktuelle Auslastung von CPU, RAM und der vollsten Platte. Werte nahe einer Grenze sind orange, Werte darüber rot. Messungen, die älter als 15 Minuten (bzw. drei Überwachungsintervalle) sind, werden nicht angezeigt.
- **Eingebaute Grenzen:** Server, deren Platte 90 %, Speicher 95 % oder CPU 90 % erreicht, lösen von selbst eine Warnung aus. Grenzen und Intervall werden unter **Einstellungen → Ressourcenüberwachung** geändert; 0 schaltet eine Grenze bzw. die Überwachung ab.
- **Benachrichtigungen:** Eine Grenze oder Prüfung, die in zwei aufeinanderfolgenden Messungen überschritten wird bzw. fehlschlägt, wird einmal gemeldet; Spitzen in einer einzelnen Messung erzeugen keine Benachrichtigungen. Auch die Erholung wird gemeldet. In Benachrichtigungskanälen gehören diese Meldungen zum Ereignis **Zustandsprüfungen und Ressourcenwarnungen**.
- **Zusätzliche Prüfungen:** Website-, Port-, Dienst- oder Skriptprüfungen sind optional. Sind sie definiert, laufen sie im selben Intervall, und ihre Ergebnisse erscheinen im Abschnitt **Zusätzliche Prüfungen (optional)**. Jede Prüfung hat die Option **Auch in den Überwachungsrunden der Agenten ausführen** (standardmäßig eingeschaltet).
- **Verlauf:** Messungen werden 30 Tage aufbewahrt. Der Prüfverlauf hält nur die Momente fest, in denen eine Prüfung von bestanden zu fehlgeschlagen (oder zurück) wechselt.
- Netzwerkdateisysteme (NFS, CIFS) werden nicht gemessen, da eine nicht erreichbare Freigabe die Messung unbegrenzt blockieren könnte. Verwenden Sie für sie eine Prüfung mit lokalem Befehl.
- **Agentenversion:** Die Ressourcenüberwachung erfordert Agent 1.0.2 oder neuer. Agenten der Version 1.0.1 haben keine Messungen gesendet; bei eingeschalteten automatischen Agentenupdates aktualisieren sich die Agenten von selbst.

### Rücksetzung (Rollback)

netio.patchman erstellt keine Snapshots von Platten oder virtuellen Maschinen. Eine Rücksetzung erfolgt, indem der Paketmanager die vorherige Version installiert:

1. Bei jedem Update-Auftrag meldet der Agent die Paketversionen vor und nach dem Auftrag. Bei älteren Agenten wird das Inventar zu Beginn des Auftrags gespeichert. Der Abschnitt **Paketänderungen** der Auftragsseite zeigt den Unterschied.
2. Wählen Sie die zurückzusetzenden Pakete aus und klicken Sie auf **Prüfen, ob die Auswahl zurückgesetzt werden kann**. Die Prüfung ändert nichts: Sie stellt fest, ob die vorherigen Versionen in den Repositorys verfügbar sind, und zeigt die Simulation des Paketmanagers.
3. Auf der Prüfseite startet **Freigeben und zurücksetzen** die Rücksetzung. Auf Wunsch werden die zurückgesetzten Pakete auf diesem Server von Updates ausgeschlossen, damit das nächste Update sie nicht wieder aktualisiert.
4. Nach der Rücksetzung liest der Agent die Versionen erneut. Jedes Paket zeigt **Zurückgesetzt** oder **Fehlgeschlagen**. Wurden einige Pakete nicht zurückgesetzt, wird der Auftrag „Teilweise erfolgreich“; er wird nie als Erfolg angezeigt. Zustandsprüfungen laufen, falls definiert, auch nach der Rücksetzung.

Einschränkungen: Pakete, deren alte Version aus dem Repository entfernt wurde, lassen sich nicht zurücksetzen. Das kommt meist bei Ubuntu-Sicherheits-Repositorys und bei Repositorys vor, die nur eine Version vorhalten. Neu installierte und entfernte Pakete sind nicht Teil einer Rücksetzung. Alpine (apk) und Windows Update werden nicht unterstützt. Eine Kernel-Rücksetzung erfordert einen Neustart. Prüfungen und Rücksetzungen werden ins Prüfprotokoll geschrieben.

## Gestaffelte Updates

Auf der Seite **Gestaffelte Updates** (Operatoren und Administratoren) wird ein Update stufenweise auf viele Server angewendet:

| Feld | Beschreibung |
|---|---|
| Server | Ausgewählte Server, eine Gruppe oder alle Server. Reihenfolge nach Servername oder nach Gruppenreihenfolge. |
| Canary-Server | In der ersten Stufe aktualisierte Server. 0 bedeutet keine Canary-Stufe. |
| Server je Stufe | Größe der folgenden Stufen |
| Maximal parallele Updates | Gleichzeitig laufende Aufträge innerhalb einer Stufe |
| Wartezeit zwischen Stufen (Minuten) | Wartezeit nach einer Stufe, bevor die nächste beginnt |
| Maximale Fehlerquote (%) | Oberhalb dieser Quote stoppt der Rollout von selbst |
| Nach der Canary-Stufe anhalten und auf meine Freigabe warten | Der Rollout hält nach der Canary-Stufe an und wartet darauf, von Hand fortgesetzt zu werden |
| Fehlgeschlagene Prüfungen als Fehler zählen | Server, deren Zustandsprüfungen nach dem Update fehlerhaft sind, zählen zur Fehlerquote |

Der Rollout läuft im Hintergrund in der Wartungsschleife des Servers (jede Minute) und geht weiter, auch wenn die Seite geschlossen wird. **Pausieren**, **Fortsetzen** und **Abbrechen** werden ins Prüfprotokoll geschrieben. Das Abbrechen eines Rollouts bricht seine noch nicht an Agenten gesendeten Aufträge ab; gestartete Aufträge laufen zu Ende. Benachrichtigungen werden gesendet, wenn die Fehlerquote überschritten wird, während nach der Canary-Stufe gewartet wird und wenn der Rollout endet. Wird ein durch die Fehlerquote gestoppter Rollout fortgesetzt, gelten die bisherigen Fehler als akzeptiert, und die Quote wird für die verbleibenden Server neu berechnet. Teilweise erfolgreiche Aufträge sowie Aufträge, die abgelaufen sind oder eine Zeitüberschreitung hatten, weil sich der Agent nicht verbunden hat, zählen als Fehler.

## Agenten

- **Registrierungsschlüssel:** werden von neuen Servern zur Registrierung verwendet. Ein Schlüssel wird nur bei seiner Erstellung angezeigt. Es wird empfohlen, ein Ablaufdatum und eine Nutzungsgrenze festzulegen. Das Widerrufen eines Schlüssels wirkt sich nicht auf registrierte Agenten aus.
- **Agenten:** Agentenversionen, Einstellungen für automatische Updates und Remote-Updates, letzte Verbindung. Agenten mit einer alten Version tragen die Kennzeichnung „Veraltet“.
- **Agentenupdates:** die vom Server verteilte Agentenversion, die Zahl der veralteten Agenten und die Release-Signatur. Bei eingeschalteten automatischen Updates aktualisieren sich Agenten selbst; andernfalls startet **Veraltete Agenten aktualisieren** ein Update für alle. Agenten, die nur signierte Updates akzeptieren, zeigen **Nur signiert**, solche, die die verteilte Version nicht übernehmen können, **Wartet auf Signatur**. Wird Signierung verwendet, zeigt der Hinweis **Signierte Agent-Updates** die Agenten, die noch keinem passenden Schlüssel vertrauen, und was zu tun ist; er verschwindet, sobald alle Agenten eingerichtet sind (Installationsanleitung, „Signed agent updates“).

## Benachrichtigungen und E-Mail

Die Seite Benachrichtigungen zeigt diese Ereignisse: neue Schwachstellen, Agenten, die die Verbindung verlieren und zurückkehren, neue Serverregistrierungen, Auftragsergebnisse, Scan- und E-Mail-Fehler sowie neue netio.patchman-Versionen.

**Neue Version:** Wird auf GitHub eine neuere netio.patchman-Version veröffentlicht, sehen Administratoren oben auf jeder Seite einen Hinweis. Der Link **Schritte zum Aktualisieren** öffnet **Einstellungen → Serverkonfiguration → Produktversion** mit der installierten und der veröffentlichten Version, einem Link zu den Änderungen und den Befehlen zum Aktualisieren. Operatoren und Betrachter sehen diesen Hinweis nicht. Sind E-Mail-Benachrichtigungen eingeschaltet, wird die neue Version auch per E-Mail angekündigt; der Link in der E-Mail öffnet die Versionshinweise. Die Prüfung wird im Abschnitt **Versionsprüfung** derselben Seite abgeschaltet, die E-Mail unter **Einstellungen → E-Mail-Benachrichtigungen**.

E-Mail-Benachrichtigungen werden auf der Seite **Einstellungen** konfiguriert:

- **Mindestschweregrad:** Für Schwachstellen unterhalb dieses Schweregrads wird keine E-Mail gesendet.
- **Ausgenutzte Schwachstellen:** Für Schwachstellen im KEV-Katalog wird unabhängig vom Schweregrad eine E-Mail gesendet.
- **Schwelle für Sammel-E-Mail:** Findet ein Scan viele neue Schwachstellen (z. B. auf einem neu hinzugefügten Server), wird statt einer E-Mail je Schwachstelle eine Zusammenfassung gesendet.
- **Empfänger:** Ist das Feld leer, erhalten alle aktiven Administratoren die E-Mails.

**Management-Zusammenfassung:** Die Option **Management-Zusammenfassung** im Abschnitt **E-Mail-Benachrichtigungen** aktiviert eine wöchentliche oder monatliche Zusammenfassung per E-Mail. Die wöchentliche wird montags um 08:00 Uhr für die Vorwoche versendet, die monatliche am 1. um 08:00 Uhr für den Vormonat (Anzeigezeitzone). Sie geht an dieselben Empfänger und enthält einen PDF-Bericht im Anhang: durchschnittlicher und niedrigster Sicherheitswert, offene kritische und hohe CVEs, aktiv ausgenutzte CVEs (KEV), Befunde mit überschrittener SLA, im Zeitraum neu aufgetretene und behobene Befunde, mittlere Behebungsdauer, Ergebnisse der Update-Aufträge, Serverzustand und die 10 Server mit dem höchsten Risiko. Die Werte werden mit der Tagesaufnahme zu Beginn des Zeitraums verglichen. Über das Feld **Management-Zusammenfassung** unten auf der Seite lässt sich die Zusammenfassung des letzten abgeschlossenen Zeitraums sofort senden oder als PDF herunterladen. Eine während eines Serverausfalls verpasste Zusammenfassung wird innerhalb von 48 Stunden nachgeholt, danach übersprungen.

Der für den E-Mail-Versand verwendete SMTP-Server wird unter **Einstellungen → Serverkonfiguration** festgelegt. Diese Seite enthält auch die Serveradresse, die Zeitzone, die Protokollstufe, die Reverse-Proxy-Einstellung und die Datenquellen für Schwachstellen (OSV, CISA KEV). Änderungen gelten ohne Neustart. Nach dem Speichern können Sie auf derselben Seite eine Test-E-Mail senden.

E-Mails werden in der Standardsprache des Servers (`PATCHMAN_LOCALE`) verfasst. Beispielbetreff auf Englisch:

```
[CRITICAL] CVE-2026-12345 - vulnerability detected on 12 servers
```

### Benachrichtigungskanäle und Integrationen

Unter **Einstellungen → Benachrichtigungskanäle** (nur Administratoren) lassen sich die Benachrichtigungen an Chat-Kanäle, Ihre eigenen Systeme, Ticketsysteme und Zabbix senden. Jeder Kanal hat zwei Filter:

- **Mindeststufe:** **Info** sendet alles, **Warnung** nur Warnungen und kritische Meldungen, **Kritisch** nur kritische Meldungen (kritische Schwachstellen, KEV-Schwachstellen, fehlgeschlagene Sicherungen).
- **Ereignisse:** Sind ein oder mehrere Ereignisse gewählt, werden nur diese gesendet, und die Stufe wird ignoriert. So lässt sich zum Beispiel das Ereignis „Update gestartet“ der Stufe Info für einen Kanal abonnieren. Ist keines gewählt, gilt nur die Stufe.

| Ereignis | Wann |
|---|---|
| Kritische CVE | Eine kritische Schwachstelle wird neu erkannt |
| Aktiv ausgenutzte Schwachstelle (KEV) | Eine Schwachstelle aus dem KEV-Katalog wird erkannt |
| Weitere neue Schwachstellen | Neue Schwachstellen, die weder kritisch noch in KEV sind |
| Software kurz vor oder nach EOL | Der Support endet bald oder hat geendet |
| Update gestartet / erfolgreich / fehlgeschlagen oder teilweise | Ein Agent hat einen Update-Auftrag abgeholt, und dessen Ergebnis |
| Rücksetzung durchgeführt | Eine Rücksetzung wurde abgeschlossen |
| Neustart erforderlich | Ein Server meldet zum ersten Mal, dass er einen Neustart braucht |
| Zustandsprüfungen und Ressourcenwarnungen | Eine Prüfung ist vor oder nach einem Update fehlgeschlagen, oder eine Ressourcengrenze wurde überschritten |
| SLA überschritten | Es gibt Befunde, deren Behebungsfrist abgelaufen ist |
| Sicherheitswert unter Schwelle | Der Wert eines Servers ist unter die Schwelle gefallen |
| Server offline | Ein Agent ist nicht erreichbar |
| Abweichung vom Standard | Eine neue Abweichung von einem Server-Standard wurde gefunden |
| Status des gestaffelten Rollouts | Ein Rollout wurde gestoppt, wartet auf Freigabe oder ist beendet |
| Software-Inventar geändert | Software wurde installiert, entfernt oder hat die Version gewechselt |
| Weitere Benachrichtigungen | Sicherungsfehler, neue Versionen, abgelaufene Risikoakzeptanzen und anderes |

„Update gestartet“ und „Neustart erforderlich“ treten häufig auf und werden daher nicht unter Benachrichtigungen gespeichert; sie werden nur an Kanäle gesendet, die sie abonniert haben.

| Typ | Was Sie brauchen |
|---|---|
| Slack | Eine **Incoming Webhook**-Adresse für den Kanal (`https://hooks.slack.com/services/…`) |
| Microsoft Teams | Die im Kanal mit **Workflows → "Post to a channel when a webhook request is received"** erstellte Adresse. Nachrichten kommen als Adaptive Card mit der Schaltfläche „Im Dashboard öffnen“ an. |
| Telegram | Das Token eines mit @BotFather erstellten Bots und die Chat-ID (`-100…` für Gruppen, `@channel_name` für Kanäle). Der Bot muss Mitglied der Gruppe sein. |
| Webhook (JSON) | Die Adresse Ihres Systems. Body- und Signaturformat siehe unten. |
| Jira | Jira-Adresse, Benutzer (bei Jira Cloud die E-Mail-Adresse), API-Token (bei Jira Server ein Personal Access Token), Projektschlüssel und Vorgangstyp (Standard `Task`). Jede Benachrichtigung legt über die REST API v2 einen Vorgang an, mit dem Label `netio.patchman` und dem Ereignisnamen. |
| ServiceNow | Instanzadresse (`https://<instance>.service-now.com`), Benutzer, Passwort und Tabelle (Standard `incident`). Datensätze werden mit der Table API angelegt; kritische Benachrichtigungen erhalten die Dringlichkeit 1, Warnungen 2, andere 3. |
| GLPI | REST-API-Wurzel (`…/apirest.php`), das API-Token des Benutzers (user_token) und das App-Token des API-Clients. Für jede Benachrichtigung wird eine Sitzung geöffnet, ein Ticket angelegt und die Sitzung geschlossen. |
| Zabbix (Trapper) | Zabbix-Server oder -Proxy (`address:port`, Standardport 10051), der Hostname in Zabbix und der Item-Key (Standard `netio.patchman.event`). Die Benachrichtigung wird mit dem Zabbix-Sender-Protokoll als JSON-Wert an ein Text-Item vom Typ „Zabbix trapper“ gesendet. Bestätigt Zabbix nicht, dass es den Wert verarbeitet hat, gilt die Zustellung als fehlgeschlagen. |
| Syslog (SIEM) | Syslog-Server (`Adresse:Port`), Transport (TLS, TCP oder UDP), Format (RFC 5424 + JSON oder CEF) und optional eine private Zertifizierungsstelle. Details unten. |

**Webhook-Body:** Jede Benachrichtigung wird als JSON per POST gesendet, mit den Feldern `product`, `version`, `event_id`, `event` (die Ereignis-ID von oben, z. B. `update_failed`), `kind`, `level`, `title`, `text`, `link`, `url`, `params`, `created_at`. Die Header enthalten `X-Netio-Patchman-Event` (Benachrichtigungsart) und `X-Netio-Patchman-Timestamp` (Unix-Sekunden). Ist ein Signaturschlüssel angegeben:

- `X-Netio-Patchman-Signature: sha256=<hex>`: HMAC-SHA256 des Bodys (kompatibel mit früheren Versionen)
- `X-Netio-Patchman-Signature-V2: t=<time>,sha256=<hex>`: HMAC-SHA256 des Texts `<time>.<body>`. Der Empfänger kann zusätzlich die Zeit prüfen (z. B. Anfragen ablehnen, die älter als 5 Minuten sind), um erneut eingespielte alte Anfragen zu erkennen.

Prüfen Sie einen Kanal nach dem Hinzufügen mit **Testnachricht senden**. Eine fehlgeschlagene Zustellung wird höchstens dreimal wiederholt, nach 5 Sekunden, 30 Sekunden und 2 Minuten. Ein Kanal, der auf eine Wiederholung wartet, verzögert die anderen nicht. Der Fehler wird in der Kanalliste mit dem Status „Fehler“ und seiner Meldung angezeigt (es wird keine zusätzliche Benachrichtigung erstellt).

Klicken Sie auf einen Kanalnamen, um seine Seite zu öffnen. Dort ändern Sie den Ereignisfilter und sehen den **Zustellverlauf**: Zeit, Ereignis, Ergebnis, Anzahl der Versuche, Dauer und Fehlermeldung jeder Zustellung. Eine nicht zugestellte Benachrichtigung lässt sich mit **Erneut senden** noch einmal senden. Der Zustellverlauf wird so lange aufbewahrt wie die Benachrichtigungen.

Adressen, Passwörter, API-Tokens und Bot-Tokens sind Geheimnisse. Nach dem Speichern werden sie nie vollständig angezeigt und aus Fehlermeldungen entfernt. Um eines davon zu ändern, löschen Sie den Kanal und legen ihn neu an. Kanäle lassen sich mit **Deaktivieren** vorübergehend anhalten.

**Syslog (SIEM):** Benachrichtigungen werden als RFC-5424-Syslog-Nachrichten an Splunk, QRadar, Wazuh, Graylog, Elastic, rsyslog oder ein anderes SIEM gesendet. Als Transport dient **TLS** (empfohlen, RFC 5425, Standardport 6514), **TCP** (Octet Counting nach RFC 6587, Port 514) oder **UDP** (Port 514; Nachrichten über 8000 Byte werden gekürzt). Bei TLS wird das Serverzertifikat geprüft; ist es von Ihrer eigenen Zertifizierungsstelle signiert, fügen Sie deren Zertifikat als PEM hinzu. Der Nachrichtentext ist JSON (`event`, `kind`, `level`, `title`, `text`, `url`, `params`, `time`) oder ArcSight CEF; die Facility ist `local0`, der Schweregrad folgt der Stufe der Benachrichtigung (kritisch 2, Warnung 4, Info 6). Mit **Auch das Audit-Protokoll senden** wird zusätzlich jeder Audit-Eintrag (Anmeldung, Einstellungsänderung, gestarteter Auftrag) mit der Facility `log audit` (13) gesendet; diese Zustellungen erscheinen nicht im Zustellverlauf, ein Fehler wird am Kanal angezeigt.

**Grafana, Prometheus und Netdata:** Diese Systeme rufen Daten von netio.patchman ab. Prometheus liest `/metrics` (Server, Schwachstellen, Updates, Sicherheitswert, EOL, Abweichungen, gestaffelte Updates und Kanalstatus). Grafana erstellt aus diesen Prometheus-Daten Dashboards. Der Prometheus-Collector von Netdata (`go.d/prometheus`) kann dieselbe Adresse lesen. Details und Beispielkonfigurationen in [api.en.md](api.en.md) (Englisch).

## Offline-Modus

Bei Installationen ohne Internetzugang (air-gapped) schalten Sie auf der Seite **Einstellungen → Serverkonfiguration** den **Offline-Modus** ein (oder `PATCHMAN_OFFLINE=true`). In diesem Modus sendet der Server keine Anfragen an OSV, CISA KEV, EPSS, Microsoft oder endoflife.date; Schwachstellen werden auf dem Server selbst mit importierten OSV-Ökosystemarchiven abgeglichen. Es gelten dieselben Abgleichsregeln wie online (Quellpakete, RPM-Versionen mit Epoch, Anwendungsökosysteme).

1. Laden Sie die Daten auf einem Rechner mit Internetzugang mit dem auf der Seite angezeigten **Download-Befehl** herunter. Der Befehl enthält die Ökosysteme, die Ihre Installation verwendet (z. B. `-ecosystems "Debian,npm"`).
2. Kopieren Sie den Inhalt des erzeugten Ordners in den Ordner `offline` im Datenverzeichnis des Servers.
3. Der Server importiert neue oder geänderte Dateien innerhalb weniger Minuten und scannt alle Server erneut; **Jetzt importieren** startet dies ohne Wartezeit. Das Feld **Offline-Schwachstellendaten** zeigt die importierten Dateien mit Datensatzanzahl und Zeitpunkten. Wird ein Archiv aus dem Ordner entfernt, werden auch seine Datensätze entfernt.

Aktualisieren Sie die Daten regelmäßig (zum Beispiel wöchentlich): Die Ergebnisse sind nur so aktuell wie der letzte Import. Auf Windows-Servern stammen Befunde nur aus den CVEs, die Windows Update zu den Updates meldet (der Microsoft Security Update Guide wird nicht abgefragt); EOL-Daten stammen aus dem mitgelieferten Kalender. Befehle und Ordnerstruktur: [installation.md](installation.md#81-offline-mode) (Englisch).

## Automatische Sicherung

Unter **Einstellungen → Automatische Sicherung** legen Sie die tägliche Sicherungszeit und die Anzahl der aufzubewahrenden Sicherungen fest (Standard jeden Tag um 02:30, 7 Sicherungen). Die Liste **Sicherungen** unten auf derselben Seite zeigt die erstellten Sicherungen, ihre Größe und Links zum **Herunterladen**; **Jetzt sichern** erstellt sofort eine Sicherung. Eine fehlgeschlagene Sicherung erscheint unter Benachrichtigungen als kritische Warnung und wird per E-Mail gemeldet. Wie Sie Sicherungen außerhalb des Servers aufbewahren und wiederherstellen, steht in [installation.md](installation.md) (Englisch), Abschnitt 5.

## Sprache der Oberfläche

Die Oberfläche gibt es auf Türkisch, Englisch, Deutsch und Russisch. Wählen Sie die Sprache mit den Links **Türkçe · Deutsch · English · Русский** unter dem Anmeldeformular oder mit **Mein Profil → Sprache der Oberfläche**. Eine im Profil gespeicherte Sprache gilt auch bei der Anmeldung von einem anderen Gerät. Die Sprache betrifft nur Ihr Panel: E-Mails, Nachrichten in Chat-Kanälen und Systemprotokolle verwenden die Standardsprache des Servers. Benachrichtigungen werden in der von Ihnen gewählten Sprache angezeigt. In der englischen Oberfläche werden Datumsangaben als `2026-11-21` geschrieben, und CSV-Dateien verwenden `,`; Deutsch und Russisch verwenden wie Türkisch `21.11.2026` und `;`.

## Prüfprotokoll

Der Reiter **Compliance & Audit → Audit-Verlauf → Prüfprotokoll** (Administratoren) listet Anmeldungen, fehlgeschlagene Anmeldeversuche, Benutzer- und Einstellungsänderungen, gestartete Aufträge, Aktionen mit Registrierungsschlüsseln und das Entfernen von Servern, jeweils mit Benutzer und IP-Adresse. Gruppenänderungen, das Ein- und Ausschalten der Zwei-Faktor-Authentifizierung, falsche Bestätigungscodes und abgelaufene Risikoakzeptanzen werden ebenfalls festgehalten.

## Single Sign-on (OIDC) und LDAP/Active Directory

Administratoren richten die zentrale Anmeldung unter **Einstellungen → Anmeldung** ein. Lokale Konten funktionieren daneben weiter.

**OpenID Connect** (Keycloak, Microsoft Entra ID, Okta, Authentik, Google Workspace, ...): Legen Sie beim Anbieter einen vertraulichen Client an, fügen Sie die auf der Seite angezeigte **Weiterleitungs-URI** hinzu (gebildet aus der Basis-URL des Servers, `https://<panel>/login/oidc/callback`), geben Sie dann **Aussteller-URL (Issuer)** (HTTPS), **Client-ID** und **Client-Geheimnis** ein und schalten Sie die OIDC-Anmeldung ein. Die Anmeldeseite hat dann eine Schaltfläche **Mit ... anmelden**. netio.patchman verwendet den Authorization Code Flow mit PKCE, prüft die Signatur des ID-Tokens (RS256-/PS256-/ES256-Schlüssel aus dem JWKS des Anbieters), Aussteller, Zielgruppe (Audience), Ablauf und Nonce und weist Adressen zurück, die der Anbieter als nicht bestätigt kennzeichnet. Gruppen kommen aus dem **Gruppen-Claim** (Standard `groups`; enthält das ID-Token keinen, wird die Userinfo-Antwort verwendet).

**LDAP / Active Directory:** Benutzer geben ihren Verzeichnis-Benutzernamen (oder ihre E-Mail) und ihr Verzeichnispasswort in das normale Anmeldeformular ein. Geben Sie die **Serveradresse** (`ldaps://dc.your-domain:636` oder `ldap://...:389` mit **StartTLS**), die **Suchbasis**, ein **Dienstkonto** (oder nichts für eine anonyme Suche), den **Benutzerfilter** (Standard `(&(objectClass=person)(|(sAMAccountName={username})(uid={username})(mail={username})(userPrincipalName={username})))`) und, bei einer internen CA, deren Zertifikat ein. **Verbindung testen** prüft Dienstkonto und Suchbasis, ohne zu speichern. Passwörter werden nie unverschlüsselt an einen anderen Host gesendet (einfaches `ldap://` nur an localhost). Gruppen kommen aus dem **Gruppenattribut** (Standard `memberOf`).

**Gruppenzuordnungen**, je Zeile ein `group = value`; eine Gruppe passt über ihren vollen Wert (DN, Pfad) oder über ihren ersten `CN` bzw. ihr letztes Pfadelement, ohne Beachtung der Groß-/Kleinschreibung:

```text
# Gruppe → Rolle (admin, operator, viewer); die höchste passende Rolle gilt
patch-admins = admin
cn=linux-ops,ou=groups,dc=your-domain,dc=test = operator

# Gruppe → Hostgruppen (kommagetrennte Namen von Hostgruppen)
web-team = Web, Staging
```

- Ist die Rollenzuordnung ausgefüllt, bestimmt sie die Rolle bei jeder Anmeldung; Benutzer ohne passende Gruppe erhalten **Neue Benutzer ohne zugeordnete Gruppe** (Betrachter, Operator oder „Keine Anmeldung“). Mit „Keine Anmeldung“ können sich nur Konten anmelden, die auf der Seite Benutzer vorbereitet wurden.
- Ist die Hostgruppen-Zuordnung ausgefüllt, sehen passende Operatoren und Betrachter nur die Server dieser Gruppen (siehe [Gruppenbasierter Zugriff](#gruppenbasierter-zugriff)); Benutzer ohne Treffer werden nicht beschränkt. Administratoren werden nie beschränkt, und der letzte Administrator wird durch eine Zuordnung nie herabgestuft.
- **Vorbereitete Konten:** Wählen Sie unter **Benutzer → Neuer Benutzer** die Anmeldequelle OIDC oder LDAP (kein Passwort). Das Konto wird bei der ersten Anmeldung über die E-Mail-Adresse verknüpft. Ein lokales Konto mit derselben E-Mail-Adresse wird nie übernommen; ändern Sie zuerst seine **Anmeldequelle** auf der Benutzerseite (das beendet seine Sitzungen).
- OIDC-Konten verwenden die Mehr-Faktor-Anmeldung des Anbieters und werden nicht nach dem zweiten Schritt des Panels gefragt; LDAP-Konten können die Zwei-Faktor-Authentifizierung des Panels wie lokale Konten nutzen. Anbieter- und Verzeichniskonten ändern ihr Passwort beim Anbieter, nicht im Panel.
- **Notfallzugang (Break Glass):** Ist der Anbieter oder das Verzeichnis nicht erreichbar, funktioniert ein lokales Administratorkonto immer. `netio-patchman-server reset-password -email <address>` macht jedes Konto wieder zu einem lokalen Konto mit neuem Passwort.

Das Client-Geheimnis und das Passwort des Dienstkontos werden wie das SMTP-Passwort gespeichert und nie wieder angezeigt; lassen Sie das Feld leer, um den gespeicherten Wert zu behalten.

## Zwei-Faktor-Authentifizierung

Jeder Benutzer kann die Zwei-Faktor-Authentifizierung auf der Seite **Mein Profil** einschalten:

1. Klicken Sie auf **Authenticator-App einrichten**.
2. Fügen Sie in der Authenticator-App auf Ihrem Telefon (Google Authenticator, Microsoft Authenticator, Aegis, FreeOTP, 1Password usw.) ein neues Konto hinzu und geben Sie den angezeigten Einrichtungsschlüssel ein. Ist das Panel auf dem Telefon geöffnet, übergibt der Link **in der App öffnen** den Schlüssel direkt an die App.
3. Geben Sie den 6-stelligen Code aus der App und Ihr Passwort ein und klicken Sie dann auf **Prüfen und einschalten**.

Ist sie eingeschaltet, werden **10 Wiederherstellungscodes** einmalig angezeigt. Jeder Code kann einmal zur Anmeldung verwendet werden, wenn das Telefon nicht verfügbar ist; bewahren Sie sie an einem sicheren Ort auf. Wiederherstellungscodes lassen sich auf derselben Seite erneuern; das erfordert das Passwort und einen gültigen Code und macht die alten Codes ungültig.

Nach dem Passwort fragt die Anmeldung nach dem Code. Der Code ändert sich alle 30 Sekunden; eine Abweichung der Telefonuhr von ±30 Sekunden wird toleriert. Ein bereits verwendeter Code wird kein zweites Mal akzeptiert. Nach fünf falschen Codes muss die Anmeldung von vorn beginnen.

**Pflicht:** Ein Administrator kann **Einstellungen → Sicherheit → Zwei-Faktor-Authentifizierung für alle Benutzer vorschreiben** einschalten. Benutzer ohne Authenticator können dann nur ihre Seite Mein Profil öffnen, bis sie einen eingerichtet haben. Solange sie vorgeschrieben ist, können Benutzer die Zwei-Faktor-Authentifizierung nicht ausschalten.

**Passkeys:** Statt der Authenticator-App (oder zusätzlich) können Benutzer den zweiten Schritt mit einem Passkey bestätigen: einem Telefon, einem Sicherheitsschlüssel (FIDO2) oder der Entsperrung des Computers per Fingerabdruck oder Gesichtserkennung. Geben Sie unter **Mein Profil → Passkeys** dem Passkey einen Namen, geben Sie Ihr Passwort ein und klicken Sie auf **Passkey hinzufügen**; bis zu 10 Passkeys können hinzugefügt werden. Ein Passkey kann der einzige zweite Faktor sein: Der erste schaltet die Zwei-Faktor-Authentifizierung ein und zeigt die 10 Wiederherstellungscodes. Bei der Anmeldung bestätigt **Mit Passkey fortfahren** den zweiten Schritt; Wiederherstellungscodes funktionieren weiterhin. Verzeichniskonten (LDAP) bestätigen mit ihrem Verzeichnispasswort. Konten, die sich über einen OIDC-Anbieter anmelden, verwenden stattdessen die eigene Mehr-Faktor-Anmeldung des Anbieters und werden nicht nach dem zweiten Schritt des Panels gefragt (auch nicht, wenn er vorgeschrieben ist). Passkeys erfordern, dass das Panel über einen Domainnamen per HTTPS (oder auf `localhost`) geöffnet wird; das Panel verwendet die Basis-URL des Servers als Relying Party. Passkeys sind hier ein zweiter Faktor, kein Ersatz für das Passwort.

**Telefon verloren:** Ein Administrator entfernt den Authenticator des Benutzers mit **Benutzer → (Benutzer) → Zwei-Faktor-Authentifizierung zurücksetzen**; die offenen Sitzungen des Benutzers werden beendet. Ist der Administrator selbst ausgesperrt, verwenden Sie auf dem Server den Befehl `netio-patchman-server reset-mfa -email <address>` (siehe [installation.md](installation.md), Englisch).
