# Mimari ve güvenlik modeli

🇬🇧 [English](architecture-and-security.md) · 🇹🇷 **Türkçe** · ⏱️ Okuma süresi: yaklaşık 15 dakika

Bu belge netio.patchman'in nasıl kurulduğunu, hangi bileşenin hangisine güvendiğini, verinin bileşenler arasında nasıl
aktığını ve onu hangi önlemlerin koruduğunu anlatır. Nerede çalıştıracağına karar veren sistem yöneticileri, güvenlik
incelemesi yapanlar ve katkıda bulunacak geliştiriciler içindir.
[README](../README.tr.md)'ye dön · [Wiki](https://github.com/alptekinsunnetci/netio.patchman/wiki/Ana-Sayfa)

> [!WARNING]
> netio.patchman sunucularınızda paket günceller, servisleri ve sunucuyu yeniden başlatır. Kullanım riski tamamen
> kullanıcıya aittir; bkz. [Sorumluluk reddi](../README.tr.md#sorumluluk-reddi).

## İçindekiler

- [1. Bileşenler](#1-bileşenler)
- [2. Veri akışları](#2-veri-akışları)
- [3. Güven sınırları](#3-güven-sınırları)
- [4. Ajan](#4-ajan)
- [5. Sunucu ve web arayüzü](#5-sunucu-ve-web-arayüzü)
- [6. Saklanan veri](#6-saklanan-veri)
- [7. Dışarıya yapılan bağlantılar](#7-dışarıya-yapılan-bağlantılar)
- [8. netio.patchman'in kendi güncellemeleri](#8-netiopatchmanin-kendi-güncellemeleri)
- [9. Denetim kaydı ve kanıt bütünlüğü](#9-denetim-kaydı-ve-kanıt-bütünlüğü)
- [10. Tehdit modeli](#10-tehdit-modeli)
- [11. Sıkılaştırma listesi](#11-sıkılaştırma-listesi)
- [12. Güvenlik açığı bildirimi](#12-güvenlik-açığı-bildirimi)

## 1. Bileşenler

```mermaid
flowchart LR
    subgraph Yönetilen sunucular
        A1[Ajan<br/>Linux: root, systemd/OpenRC<br/>Windows: LocalSystem hizmeti]
    end
    subgraph Merkezi sunucu - Docker Compose
        S[netio-patchman-server<br/>web arayüzü, ajan API'si, REST API,<br/>tarayıcı, zamanlayıcı, kanıt toplayıcı]
        DB[(PostgreSQL 17<br/>dışarıya port açılmaz)]
        U[updater<br/>isteğe bağlı profil]
    end
    B[Tarayıcı] -- HTTPS, oturum çerezi --> S
    C[Otomasyon, Prometheus] -- HTTPS, API anahtarı --> S
    A1 -- HTTPS, ajan sırrı<br/>bağlanma, rapor, iş sonucu --> S
    S --> DB
    S -- HTTPS, salt okuma --> F[OSV.dev, CISA KEV, FIRST EPSS,<br/>Microsoft MSRC, endoflife.date,<br/>GitHub'daki VERSION dosyası]
    S -- isteğe bağlı --> N[SMTP, Slack, Teams, Telegram,<br/>webhook, Jira, ServiceNow, GLPI, Zabbix]
    U -. Docker soketi, depo .-> S
```

| Bileşen | Görevi | Çalıştığı kullanıcı |
|---|---|---|
| `netio-patchman-server` | Tek Go programı (CGO kapalı): web arayüzü, ajan API'si, REST API, Prometheus metrikleri, açık tarayıcı, zamanlayıcı, kademeli güncellemeler, bildirimler, kanıt toplayıcı, yedekleme | Konteyner, ayrıcalıksız kullanıcı, 8080 portu |
| PostgreSQL 17 | Tüm durum (küçük ve test kurulumları için SQLite da desteklenir) | Compose iç ağında konteyner, dışarıya port açılmaz |
| `netio-patchman-agent` | Envanteri ve bekleyen güncellemeleri toplar, işleri çalıştırır, kaynak kullanımını bildirir | `root` (Linux), `LocalSystem` (Windows): paket yöneticileri bunu gerektirir |
| `updater` (isteğe bağlı) | Yönetici panelden istediğinde sunucuyu Git deposundan günceller | Docker soketine erişen konteyner, yalnızca `updater` Compose profiliyle |

## 2. Veri akışları

**Bağlantıyı her zaman ajan başlatır.** Ajan hiçbir portu dinlemez. Varsayılan olarak dakikada bir sunucuya bağlanır;
yanıtta kendisi için kuyruğa alınmış işler, envanter raporunun zamanı gelip gelmediği ve izleme planı bulunur.

| Akış | Yön | İçerik |
|---|---|---|
| Kayıt | ajan → sunucu | Kayıt anahtarı ve sunucu bilgileri; sunucu bir kimlik ve yeni bir ajan sırrı döndürür |
| Bağlanma (check-in) | ajan → sunucu | Sunucu bilgileri; yanıt: işler, rapor ve izleme planı |
| Rapor | ajan → sunucu (gzip) | Kurulu paketler, bekleyen güncellemeler, yeniden başlatma durumu, servisler, ürün sürümleri |
| İş sonucu | ajan → sunucu | Çıkış kodu, sınırlı çıktı, hâlâ bekleyen paketler, yapılandırılmış sonuçlar (sağlık, önizleme, geri dönüş) |
| İzleme | ajan → sunucu | Sağlık kontrolü sonuçları; işlemci, bellek, takas ve disk kullanımı |
| Ajan indirme | ajan → sunucu | Kendini güncellemek için ajan dosyası, işteki SHA-256 ile ve imza anahtarı tanımlı ajanlarda sürüm imzasıyla doğrulanır |
| Veri kaynakları | sunucu → internet | Güvenlik açığı ve destek verisi (salt okuma, bkz. [bölüm 7](#7-dışarıya-yapılan-bağlantılar)) |
| Bildirimler | sunucu → kanallar | Tanımladığınız e-posta ve sohbet/kayıt sistemlerine mesajlar |

Güvenlik açığı eşleştirmesi sunucuda yapılır; ajan yalnızca paket adlarını ve sürümlerini bildirir. Windows sunucuları
bekleyen KB güncellemelerini bildirir; sunucu bunların hangi CVE'leri kapattığını Microsoft Security Update Guide'a sorar.

## 3. Güven sınırları

| Sınır | Geçen veri | Koruma |
|---|---|---|
| Tarayıcı ↔ sunucu | Kullanıcı işlemleri | TLS (yerleşik veya ters vekil), oturum çerezi, CSRF anahtarı, Origin/Referer denetimi, CSP, roller |
| Otomasyon ↔ sunucu | REST API çağrıları | TLS, API anahtarları (`npat_…`), salt okunur anahtarlar, IP bazında hatalı deneme sınırı |
| Ajan ↔ sunucu | Envanter, işler, sonuçlar | TLS (isteğe bağlı özel CA), sunucuya özel ajan sırrı, IP bazında hatalı deneme sınırı, iki tarafta girdi doğrulama |
| Sunucu ↔ veritabanı | Tüm veri | İç ağ, salt okunur birimden okunan üretilmiş parola |
| Sunucu ↔ internet | Herkese açık güvenlik verisi | Sabit ve değiştirilebilir adreslere HTTPS; yanıtlar veri olarak işlenir, asla çalıştırılmaz |
| Sunucu ↔ Docker ana makinesi | Kendini güncelleme (isteğe bağlı) | Updater konteyneri yalnızca `updater` profiliyle vardır; istekten hiçbir girdi almaz |
| Sunucu ↔ kimlik sağlayıcı | OIDC ile giriş (isteğe bağlı) | HTTPS keşif ve token istekleri, PKCE'li yetkilendirme kodu akışı, sağlayıcının JWKS'ine göre doğrulanan imzalı ID token (yayıncı, hedef kitle, süre, nonce) |
| Sunucu ↔ dizin | LDAP ile giriş (isteğe bağlı) | `ldaps://` ya da StartTLS (düz bağlantı yalnızca localhost'a), isteğe bağlı iç kök sertifika, kaçışlı arama filtresi, parola kullanıcının kendi bind'iyle denetlenir |
| Ajan ↔ konteynerler | İmaj envanteri (Linux, isteğe bağlı) | Konteyner köküne `os.Root` ile salt okuma erişimi (sembolik bağlantıyla dışarı çıkılamaz), konteyner içinde komut çalıştırılmaz |

**Ajan, hangi işleri çalıştıracağı konusunda sunucuya güvenir.** Bu yüzden en değerli hedef sunucudur: onu ele geçiren
her yönetilen sunucuda paket güncelleyebilir, servisleri ve sunucuyu yeniden başlatabilir (ancak komut gönderemez, aşağıya
bakın). İmza anahtarı olmayan ajanlara root olarak çalışacak kendi ajan dosyasını da dağıtabilir; bu yolu
[imzalı ajan güncellemeleri](#4-ajan) kapatır. Sunucuyu diğer yapılandırma yönetim sistemleri gibi koruyun.

## 4. Ajan

**Dinlenen port yok, kabuk yok, uzaktan komut yok.**

- İşler sabit türlerdir (`refresh`, `upgrade_security`, `upgrade_all`, `upgrade_packages`, `restart_services`,
  `reboot`, `agent_update`, `health_check`, `preview`, `rollback`). Her biri sabit paket yöneticisi komutlarına karşılık
  gelir (apt, dnf/yum, zypper, apk, Windows Update) ve kabuk kullanılmadan `exec` ile başlatılır.
- Paket adları sunucuda ve ajanda yeniden doğrulanır (`protocol.ValidPackageName`); servis adları da öyle
  (`ValidServiceName`). Hariç tutma kalıpları aynı kurallarla ayrıştırılır.
- Panel ajana komut satırı gönderemez. `command` türündeki özel sağlık kontrolleri yalnızca `<yapılandırma dizini>/health.d/`
  içindeki, root'a ait ve grup ya da diğer kullanıcılarca yazılamayan dosyaları çalıştırır; sunucu yalnızca dosyanın adını bildirir.
- Ajanın hiçbir zaman yeniden başlatmadığı servisler: D-Bus, logind, getty, ekran yöneticileri, ağ servisleri ve ajanın
  kendisi. Yeniden başlatma yalnızca açık bir `reboot` işiyle (veya yeniden başlatma seçeneği açık bir zamanlamayla)
  olur ve sonuç sunucuya ulaşsın diye bir dakika ertelenir.
- `PATCHMAN_REMOTE_UPDATES=false` sunucuyu yalnızca envanter gönderen hale getirir; paket işi çalıştırmaz.
- **Konteynerler** (Linux, `PATCHMAN_CONTAINERS`): Ajan çalışan konteynerleri `docker`/`podman ps` ve `inspect` ile
  listeler, ardından her imajın `os-release` dosyasını ve paket veritabanını konteynerin kök dosya sistemi üzerinden
  (`/proc/<pid>/root` ya da overlay dizini) okur. Kök `os.Root` ile açılır; konteyner içindeki bir sembolik bağlantı
  sunucudaki bir dosyayı gösteremez. Konteyner içinde hiçbir şey çalıştırılmaz; rpm veritabanı sunucudaki
  `rpm --root` ile (yalnızca sorgu) okunur. Konteyner verisi sunucuda doğrulanır, boyutu sınırlanır ve sunucu
  bulgularından ayrı tutulur.
  Kubernetes düğümlerinde containerd/CRI-O konteynerleri `crictl ps` ve `crictl inspect` (salt okunur CRI
  çağrıları) ile listelenir ve aynı biçimde okunur.
- **Uygulama bağımlılıkları** (`PATCHMAN_APPS`): uygulama dizinlerinde (`PATCHMAN_APP_PATHS`) arka planda yapılan
  arama kilit dosyalarını, kurulu paket bilgilerini, Go derleme bilgisini ve Java arşivlerindeki `pom.properties`
  dosyalarını okur. Dosyaları yalnızca okumak için açar, paket yöneticisi ya da başka bir program çalıştırmaz; kökün
  altındaki sembolik bağlantıları izlemez, kökün dosya sisteminden çıkmaz (ağ bağlantı noktalarına girmez); derinlik,
  girdi sayısı, dosya boyutu (metin 64 MiB, Go ikilisi 256 MiB, arşiv 512 MiB) ve dosya sayısı sınırlıdır. Sonuç
  sunucuda doğrulanır, boyutu sınırlanır (`protocol.CleanApps`) ve sunucu bulgularından ayrı tutulur.
- **Kimlik bilgileri:** kayıt anahtarı yalnızca kayıt için bir kez kullanılır; sonrasında ajan kendi sırrıyla (32 rastgele
  bayt) kimlik doğrular. Sır durum dizininde tutulur (`/var/lib/netio-patchman`, izin 0700; Windows'ta
  `C:\ProgramData\netio-patchman`). Sunucu yalnızca SHA-256 özetini saklar. Sunucu panelden silinince sır geçersiz olur.
- **TLS:** ajan sunucu sertifikasını sistem kök sertifikaları ve isteğe bağlı bir CA dosyasıyla (`PATCHMAN_CA_FILE`)
  doğrular. Düz HTTP yalnızca `http://` adresi yapılandırırsanız kullanılır.
- **Kendini güncelleme:** iş bir sürüm, bir SHA-256 özeti ve `/downloads/agent/` altında bir yol içerir. Ajan dosyayı
  indirir, özeti karşılaştırır, yeni dosyayı `-version` ile çalıştırıp sürümünü denetler, eskisini `.previous` olarak
  saklar ve ancak bundan sonra kendini değiştirir. `PATCHMAN_AUTO_UPDATE=false` bunu kapatır.
- **İmzalı ajan güncellemeleri:** sürüm imza anahtarlarına güvenen bir ajan (Ed25519; yapılandırmadaki
  `PATCHMAN_UPDATE_KEYS` veya sunucu ayarından bir kez `<durum dizini>/update-keys` dosyasına kaydedilen anahtarlar)
  yalnızca sürüm, platform ve SHA-256 üzerindeki imzası bu anahtarlardan biriyle doğrulanan sürümleri kurar, kendi
  sürümünden eskisini hiç kurmaz. Gizli anahtar sunucunun dışında oluşturulur ve kullanılır (`netio-patchman-server
  agent-key` / `agent-sign`); sunucu yalnızca `.sig` dosyalarını dağıtır, bu yüzden ele geçirilen bir sunucu dosya
  imzalayamaz. Kaydedilen anahtarlar sunucudan değişmez; ilk kayıt o andaki sunucuya güvenir, yapılandırmadaki
  anahtarlar güvenmez.
- **Windows:** Windows Update betiği ajan dosyasına gömülüdür ve `-EncodedCommand` ile başlatılır; girdisini ortam
  değişkenlerinden alır, iş mesajları ileti kataloğundan gelir. Böylece hiçbir kullanıcı metni betik koduna dönüşmez.
- Ajan root olarak çalışır, çünkü paket yöneticileri bunu gerektirir. systemd altında `PrivateTmp` kullanılır; dosya
  sistemi kısıtlaması bilinçli olarak kullanılmaz, çünkü paket betikleri normal bir yükseltmenin yazdığı her yere yazabilmelidir.

## 5. Sunucu ve web arayüzü

**Hesaplar ve oturumlar**

- Parolalar: 600.000 yinelemeli, rastgele tuzlu PBKDF2-SHA256.
- Oturumlar: `HttpOnly`, `SameSite=Lax` çerezde 32 rastgele bayt (HTTPS'te `Secure`); yalnızca SHA-256 özeti saklanır;
  12 saat işlem yapılmazsa oturum biter.
- İki adımlı doğrulama: TOTP (RFC 6238), tekrar kullanılan kodlar reddedilir, özetleri saklanan on tek kullanımlık
  kurtarma kodu. Yöneticiler tüm kullanıcılar için zorunlu kılabilir; bekleyen ikinci adım bellekte 5 dakika ve 5 deneme tutulur.
- İkinci adım olarak geçiş anahtarları (WebAuthn): ES256, EdDSA veya RS256 açık anahtarlar; sunucu güvenen taraf kimliği
  özetini (HTTPS temel adresinden), kullanıcı varlığı bayrağını, tek kullanımlık ve bellekte tutulan sınamayı, kaynağı
  (origin) ve imza sayacını denetler (geri giden sayaç reddedilir). Onay belgesi (attestation) doğrulanmaz: geçiş anahtarı
  bir modeli değil, sahipliği kanıtlar.
- Tek oturum açma (OIDC): PKCE'li (S256) yetkilendirme kodu akışı, kısa ömürlü bir çereze bağlı state ve nonce; ID token
  imzası (sağlayıcının JWKS'indeki RS/PS/ES anahtarları), yayıncı, hedef kitle/azp, süre ve nonce doğrulanır; sağlayıcının
  doğrulanmamış dediği adresler reddedilir. OIDC hesaplarının yerel parolası yoktur, sağlayıcının çok adımlı girişini kullanır.
- LDAP/Active Directory: Hizmet hesabı (ya da anonim bind) kullanıcıyı kaçışlı bir filtreyle arar, tam olarak bir kayıt
  eşleşmelidir, parola kullanıcının kendi bind'iyle denetlenir; boş parola reddedilir. Parolalar yalnızca `ldaps://` ya da
  StartTLS üzerinden gönderilir (düz bağlantı yalnızca localhost'a).
- Dış hesaplar sağlayıcı kimliği (subject) ya da dizin DN'siyle bağlanır; aynı e-postalı yerel hesap dış bir girişle hiçbir
  zaman devralınmaz. Grup eşlemeleri rolü ve sunucu grubu sınırını her girişte belirler; son yönetici rolünü kaybetmez.
  `reset-password` her hesabı yerel hesaba çevirir (acil erişim).
- Hatalı girişler IP adresi başına sınırlıdır (15 dakikada 8); hatalı API anahtarları ve ajan sırları da öyle.

**Yetkilendirme**

- Roller: yönetici > operatör > izleyici. Her adres gereken en düşük rolü belirtir.
- Operatör ve izleyiciler sunucu gruplarıyla sınırlandırılabilir. Sınır veri katmanında uygulanır: sunucuları, bulguları,
  güncellemeleri, işleri, bildirimleri, kanıtları veya raporları okuyan her sorgu kapsamı uygular; bir sayfa bir denetimi
  unutarak başka sunucuları gösteremez. Filo geneli sayfalar (zamanlamalar, ajanlar, kademeli güncellemeler) sınırlı
  kullanıcılara kapalıdır.
- REST API anahtarları (`npat_…`) sahibi kullanıcı adına çalışır, salt okunur olabilir ve süreleri dolabilir; yalnızca
  özetleri saklanır. API çerez kabul etmediği için CSRF korumasına ihtiyaç duymaz.

**İstek koruması**

- Her POST isteği oturuma özel CSRF anahtarını ve `Origin`/`Referer` başlığını denetler.
- İçerik güvenlik politikası: `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self';
  frame-ancestors 'none'; base-uri 'self'; form-action 'self'`; ayrıca `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. Arayüzde satır içi betik veya stil yoktur ve başka
  bir sunucudan hiçbir şey yüklenmez (internet erişimi olmayan ağlarda çalışır).
- Şablonlar tüm çıktıyı kaçışlar; veri kaynaklarından gelen açık açıklamaları HTML olarak değil, metin olarak gösterilir.
- CSV dışa aktarımları, tablo programlarının formül sayacağı hücrelerin başına kesme işareti koyar.
- Ters vekil arkasında `PATCHMAN_TRUST_PROXY=true` ayarlayın; böylece istemci adresleri (deneme sınırı, denetim kaydı)
  `X-Forwarded-For` başlığından alınır. Aksi halde bu başlık yok sayılır.

## 6. Saklanan veri

| Veri | Saklanma biçimi |
|---|---|
| Kullanıcı parolaları | PBKDF2-SHA256 özeti |
| Oturum anahtarları, kayıt anahtarları, ajan sırları, API anahtarları, MFA kurtarma kodları | Yalnızca SHA-256 özeti |
| TOTP gizli anahtarları | Düz (kodu doğrulamak için gerekir) |
| SMTP parolası, kanal anahtarları ve webhook sırları | Veritabanında düz (gönderim için gerekir); panelde hiçbir zaman tam gösterilmez, kaydedilen hata mesajlarından çıkarılır |
| OIDC istemci gizli anahtarı, LDAP hizmet hesabı parolası | Veritabanında düz (kullanıcı girişi için gerekir); panelde gösterilmez, denetim kaydına yazılmaz |
| Geçiş anahtarı açık anahtarları | Düz (açık anahtardır; gizli anahtar sunucuya hiç ulaşmaz) |
| Syslog kanalının CA sertifikası | Düz (açık sertifikadır; SIEM'in TLS sertifikasını doğrulamak için) |
| Çevrimdışı açık verisi | `<veri>/offline` klasöründen içe aktarılan, herkese açık OSV kayıtları; veritabanında gzip ile sıkıştırılmış |
| Veritabanı parolası | İlk açılışta `netio-patchman-db` birimine üretilir, sunucuya salt okunur bağlanır |
| Envanter, bulgular, işler, denetim kaydı, kanıtlar | Veritabanı |

- **Yedekler** (`<veri>/backups`, günlük; ayrıca CLI `backup`) veritabanının tam SQLite kopyalarıdır. Yukarıdaki
  yapılandırma sırlarını içerirler: yedekleri parolalar gibi saklayın ve taşıyın. Panelden indirmek yalnızca yöneticilere
  açıktır ve denetim kaydına yazılır.
- Saklama süreleri: çözülen bulgular, biten işler ve bildirimler `retention.days` ayarına uyar (varsayılan 90 gün);
  denetim kaydı 365 gün tutulur; uyum kanıtlarının kendi saklama süresi vardır (varsayılan 1095, en az 400 gün).
- İçe aktarılan çevrimdışı açık verisi veritabanının, dolayısıyla her yedeğin parçasıdır; yedekler bu veri kadar büyür.
- Veritabanı adresi hiçbir zaman günlüklere yazılmaz.

## 7. Dışarıya yapılan bağlantılar

Sunucuya internetten gelen bağlantı gerekmez. Sunucu şu adreslere salt okuma amaçlı HTTPS istekleri yapar:

| Hedef | Amaç | Ayar |
|---|---|---|
| `api.osv.dev` | Güvenlik açığı kayıtları | `PATCHMAN_OSV_URL` / Sunucu yapılandırması |
| CISA KEV kataloğu | Aktif olarak istismar edilen açıklar | `sources.kev_*` |
| FIRST EPSS | İstismar olasılığı | `sources.epss_*` |
| Microsoft Security Update Guide | Windows KB güncellemelerinin kapattığı CVE'ler | `PATCHMAN_MSRC_URL` |
| endoflife.date | Destek takvimleri | `PATCHMAN_EOL_URL` |
| GitHub'daki `VERSION` dosyası | Yeni sürüm bildirimi (yalnızca User-Agent gönderilir) | `PATCHMAN_UPDATE_CHECK_URL=off` kapatır |
| Kimlik sağlayıcınız / dizininiz | Giriş (yalnızca yapılandırıldıysa) | Sistem Ayarları → Oturum açma |

Her adres değiştirilebilir (örneğin iç ağdaki bir yansıya) veya özellik kapatılabilir. Bu isteklerle ağınızdan envanter
ya da sunucu bilgisi çıkmaz; OSV sorguları yalnızca paket adı ve sürümünü içerir. Bildirimler yalnızca tanımladığınız
kanallara gider. Denetim kayıtlarını da gönderen bir syslog kanalı her denetim kaydını (kullanıcı, IP adresi, işlem,
hedef) SIEM'inize iletir: SIEM güvenilir bir ağ kesiminde değilse TLS aktarımını kullanın (sertifika doğrulanır,
istenirse özel bir sertifika yetkilisine göre).

**Çevrimdışı mod** (`PATCHMAN_OFFLINE`, Sunucu yapılandırması) OSV, CISA KEV, EPSS, Microsoft Security Update Guide ve
endoflife.date isteklerini kapatır. Açık verisi bu durumda yalnızca bir yöneticinin `<veri>/offline` klasörüne koyduğu
dosyalardan (OSV ekosistem arşivleri, KEV kataloğu, EPSS dosyası) okunur; dosyalar başka bir makinede
`netio-patchman-server offline-download` ile indirilir. Arşivler veri olarak ayrıştırılır (ZIP içindeki JSON kayıtları,
kayıt başına boyut sınırı); içlerindeki hiçbir şey çalıştırılmaz. Sürüm denetimi ve oturum açma ayrı ayarlardır.

## 8. netio.patchman'in kendi güncellemeleri

- **Ajanlar** [bölüm 4](#4-ajan)'te anlatıldığı gibi, sunucu imajındaki ajan dosyalarından ya da varsa yöneticinin
  `<veri dizini>/agent` klasörüne koyduğu imzalı derlemeden kendilerini günceller.
- **Sunucu** `git pull` ve `docker compose up -d --build` ile ya da isteğe bağlı `updater` servisiyle panelden
  güncellenir. Bu servis Docker soketini bağlar; bu, Docker ana makinesinde root yetkisine denktir. `updater` profilini
  açmadıkça başlatılmaz. Sunucu yalnızca bir istek dosyası yazar; updater depodaki sabit betiği (pull, yedek, derleme,
  yeniden başlatma, sağlık denetimi) istekten hiçbir parametre almadan çalıştırır. Docker soketine erişen bir konteyner
  istemiyorsanız profili kapalı bırakın.

## 9. Denetim kaydı ve kanıt bütünlüğü

- Güvenlikle ilgili işlemler (girişler ve başarısız denemeler, kullanıcı ve rol değişiklikleri, MFA değişiklikleri,
  ayarlar, işler, onaylar, zamanlamalar, kademeli güncellemeler, anahtar değişiklikleri, yedekler, dışa aktarmalar, uyum
  raporları) kullanıcı ve IP adresiyle denetim kaydına yazılır.
- Uyum kanıt deposu işleri, çözülen bulguları, denetim kaydını, sapmaları, yedekleri ve günlük sunucu durumlarını yalnızca
  ekleme yapılan bir tabloya kopyalar. Her kaydın SHA-256 özeti içeriğini ve bir önceki kaydın özetini kapsar; zincirin
  başı ayrıca saklanır. **Denetim Geçmişi → Kanıt bütünlüğü** zinciri yeniden hesaplar ve değiştirilen, silinen veya araya
  eklenen kayıtları gösterir. Kesinleşen rapor sürümleri dondurulur ve kendi özetlerini taşır.
- Bu mekanizmalar değişikliği tespit edilebilir kılar, imkânsız kılmaz: veritabanına ve sunucuya erişimi olan bir
  saldırgan zinciri yeniden oluşturabilir. Bağımsız kanıt gerekiyorsa kesinleşen rapor sürümlerini (özetleriyle PDF/JSON)
  dışa aktarın ve sunucu dışında saklayın.

## 10. Tehdit modeli

| Tehdit | Önlem | Kalan risk |
|---|---|---|
| Çalınan yönetici parolası | PBKDF2, deneme sınırı, zorunlu kılınabilen MFA, denetim kaydı | Oltalamayla ele geçirilen TOTP kodları |
| Ele geçirilen sunucu | Ajanlar yalnızca sabit iş türlerini, doğrulanmış adları kabul eder, komut çalıştırmaz; ajan sırları özetle saklanır; imza anahtarı tanımlı ajanlar yalnızca sunucu dışında imzalanmış ajan sürümlerini kurar | Saldırgan tüm sunucularda güncelleme, servis yeniden başlatma ve yeniden başlatma yapabilir, imza anahtarı olmayan ajanlara kendi dosyasını dağıtabilir; sunucuyu buna göre koruyun |
| Kötü niyetli ajan veya çalınan ajan sırrı | Sunucuya özel sır; sunucu tüm girdiyi doğrular ve sınırlar; diğer sunucuların verisi okunamaz | Kendi sunucusu için yanlış envanter gönderebilir |
| Ajanla sunucu arasındaki ağ saldırganı | Sertifika doğrulamalı TLS, özel CA seçeneği | Yalnızca `http://` kullanılırsa |
| CSRF, tıklama tuzağı, XSS | CSRF anahtarı + Origin denetimi, `frame-ancestors 'none'`, katı CSP, kaçışlanan şablonlar | — |
| Kötü niyetli veri kaynağı | Veri olarak işlenir, metin olarak gösterilir, asla çalıştırılmaz | Yanlış veya eksik açık verisi bulguları etkiler |
| Sızan yedek dosyası | Tüm anahtar ve parolalar özetle saklanır | Yapılandırma sırları (SMTP, kanallar) ve envanter okunabilir |
| Updater'daki Docker soketi | Varsayılan kapalı, sabit betik, istekten parametre yok | Açıkken Docker ana makinesinde root yetkisine denk |
| Kanıtların değiştirilmesi | Özet zinciri, kesin sürümler, dışa aktarımlar | Tam erişimi olan saldırgan zinciri yeniden oluşturabilir |

## 11. Sıkılaştırma listesi

1. Paneli yalnızca HTTPS üzerinden sunun (`PATCHMAN_TLS_CERT_FILE`/`PATCHMAN_TLS_KEY_FILE` ile yerleşik TLS veya
   `PATCHMAN_TRUST_PROXY=true` ile ters vekil) ve `PATCHMAN_BASE_URL` değerini `https://` adresi yapın.
2. Gerekmiyorsa paneli internete açmayın; ajanların yalnızca sunucuya erişebilmesi yeterlidir.
3. Tüm kullanıcılar için iki adımlı doğrulamayı zorunlu kılın (**Sistem Ayarları → Güvenlik**).
4. Herkese gereken en düşük rolü verin, ekipler için grup sınırı kullanın, süreli ve salt okunur API anahtarları tercih edin.
5. Kısa süreli ve kullanım sınırlı kayıt anahtarları kullanın, kurulum bitince iptal edin.
6. Panelden güncelleme kullanmıyorsanız `updater` profilini kapalı tutun.
7. Yedek dosyalarını parolalar gibi koruyun; sunucu dışına şifreli kopyalayın.
8. Yalnızca envanteri izlenecek sunucularda uzaktan güncellemeleri kapatın (`PATCHMAN_REMOTE_UPDATES=false`).
9. İnternet erişimi olmayan ağlarda veri kaynaklarını iç yansılara yönlendirin veya kullanmadıklarınızı kapatın.
10. Denetim kaydını ve kanıt bütünlüğü denetimini düzenli olarak gözden geçirin.
11. Ajan sürümlerini sunucu dışında tutulan bir anahtarla imzalayın ve açık anahtarı ajanlara, tercihen yapılandırmalarındaki
    `PATCHMAN_UPDATE_KEYS` ile verin (kurulum kılavuzu, "İmzalı ajan güncellemeleri").

## 12. Güvenlik açığı bildirimi

Güvenlik sorunlarını herkese açık bir konu (issue) açmadan GitHub üzerinden özel olarak bildirin
([Report a vulnerability](https://github.com/alptekinsunnetci/netio.patchman/security/advisories/new)). Sürümü, etkilenen bileşeni ve sorunu yeniden üretme adımlarını ekleyin. Desteklenen
sürümler, kapsam ve süreç: [güvenlik politikası](../SECURITY.md#türkçe-özet).
