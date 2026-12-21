# Monitorozo használati kézikönyv

## Belépés

Nyisd meg:

```text
https://monitor.acuwall.hu/
```

Az admin jelszó az, amelyből a telepítéskor a `monitorozo-server hash-password`
paranccsal készült a hash.

### Kétlépcsős azonosítás (kötelező, 1.7.0 óta)

A jelszó után mindig egy hitelesítő alkalmazás (Google Authenticator, Microsoft
Authenticator, 1Password stb.) 6 jegyű kódja is kell; csak jelszóval a
felület nem érhető el.

- **Első belépéskor** a jelszó után a „Hitelesítő beállítása” oldal jön: olvasd be
  a QR-kódot (vagy add meg kézzel a kulcsot), és írd be az első kódot. Ezzel kész.
- Egy kód csak egyszer használható; 5 hibás kód után újra a jelszó kell.
- **Elveszett/új telefon:** a monitorgépen (a szolgáltatás felhasználójával és
  környezetével, hogy az adatbázis jogai ne változzanak):

  ```bash
  sudo systemd-run --uid=monitorozo-server -p EnvironmentFile=/etc/monitorozo/server.env \
    --wait --pipe /usr/local/bin/monitorozo-server -config /etc/monitorozo/server.yaml reset-mfa
  ```

  Utána a következő belépéskor újra beállítható. Amíg nincs beállítva, aki tudja
  a jelszót, az állítja be — ezért a visszaállítás után azonnal lépj be.
- A titkos kulcs titkosítva van az adatbázisban, a `session_secret`-ből képzett
  kulccsal. Ha a `session_secret` megváltozik, a kulcs olvashatatlan lesz: a
  belépés ezt kiírja, és a fenti `reset-mfa` kell.

## Főoldal

A dashboard a beérkező agent jelentésekből mutatja a szerver állapotát.

Fontos mezők:

- **Szerverek**: a konfigurált agentek is látszanak, akkor is, ha még nincs mérésük.
- **Kapcsolat és mérés**: az utolsó kapcsolat és a mérés frissessége külön állapot.
  A kapcsolódó agent küldhet régi, korábban sorba állított adatokat is.
- **CPU**: aktuális processzorhasználat százalékban.
- **RAM**: aktuális memóriahasználat százalékban.
- **Cserehely**: swap használat a lenyitható részletekben, ha van swap.
- **Üzemidő**: a figyelt szerver uptime értéke.
- **Tárhelyhasználat**: szerveroldali csatolási útvonal, eszköz, foglaltság,
  szabad hely és változás az előző méréshez képest, a két mérés közti idővel.
  Összehasonlítás csak azonos útvonal, eszköz és teljes kapacitás esetén történik.
  Ez teljes fájlrendszert mér, nem almappákat. A lemezriasztás megadja a
  megfelelő `df` és `du` ellenőrzés útvonalát is.
- **Lemez I/O és hálózat**: a lenyitható részletekben; az írási sebesség
  nem azonos a tárhely foglaltságának növekedésével.
- **Biztonság**: a tárhely alatt, minden szerverkártyán.
  - *Csomagok*: „Frissítés vár: N · ebből biztonsági: M · Újraindítás
    szükséges: igen/nem” és az utolsó ellenőrzés ideje. Újraindításnál
    zárójelben a `/run/reboot-required.pkgs` csomagjai látszanak. Ha az agentben
    a `packages` ki van kapcsolva, „Csomagállapot nem érkezik” jelenik meg. Az
    `apt-check` hibáját (például hiányzó `update-notifier-common`) figyelmeztetés
    mutatja; ilyenkor a legutóbbi sikeres számok maradnak láthatók.
  - *CVE-táblázat*: a futó konténerek képei, képenként a kritikus, magas és
    közepes súlyosságú sérülékenységek száma, mellettük „javítható: x/y/z”
    (amelyre a csomag javított verziója már elérhető). Piros a sor, ha van
    javítható kritikus hiba; sárga, ha javítható magas/közepes hiba van, vagy a
    kép vizsgálata sikertelen; zöld egyébként. Fölötte a vizsgálat ideje és a
    szkenner verziója. A javítható kritikus CVE és a függő újraindítás a
    kártya figyelmeztetései között is megjelenik.

A Biztonság rész adatai a napi CVE-vizsgálatból (`monitorozo-cvescan.timer`) és
az óránkénti `apt-check` futásból származnak, nem 10 másodpercenként frissülnek.

A mérések oldalújratöltés nélkül frissülnek. A lenyitott részletek, a grafikon
időtartama és az email-űrlap megmaradnak. A rendszer 15 másodpercenként is
ellenőrzi az állapotot, így az offline állapot élő esemény nélkül is megjelenik.
Frissítési hiba esetén az utolsó adatok maradnak láthatók, hibaüzenettel.

## Előzmények

A CPU / RAM előzmény grafikon időtartama választható:

- 1 óra
- 24 óra
- 7 nap
- 30 nap
- 90 nap

A nyers adatok alapból 7 napig, az órás aggregátumok 90 napig maradnak meg.

## Riasztások

A **Beavatkozásra vár** szekció a fennálló riasztásokat mutatja, elöl a kritikus
hibákkal. Minden riasztás tartalmazza a mért értéket, a küszöböt, az érintett
szervert és erőforrást, valamint az ellenőrzéshez javasolt teendőt.

Tipikus riasztások:

- magas CPU használat
- magas memóriahasználat
- magas vagy kritikus lemezhasználat
- agent nem elérhető
- systemd szolgáltatás nem elérhető
- Docker konténer leállt vagy hibás
- HTTP ellenőrzés sikertelen
- TLS tanúsítvány hamarosan lejár
- biztonsági frissítés függőben (figyelmeztetés, ha a `security_update_grace`,
  alapból 72 óra, után is vár biztonsági frissítés)
- újraindítás szükséges (figyelmeztetés `reboot_required_grace`, alapból
  168 óra után)
- javítható kritikus CVE a konténerképben (kritikus, képenként; megszűnik, ha a
  kép már nem fut vagy a frissített képben nincs javítható kritikus hiba)
- CVE-vizsgálat elavult (figyelmeztetés, ha nem készült vizsgálat, vagy a
  legutóbbi régebbi, mint `vulnerability_scan_max_age`, alapból 48 óra)

- az AcuSoft hibát jelez (ellenőrzésenként, pl. adatbázis, háttérsor,
  ütemező; figyelmeztetés vagy kritikus, ahogy az alkalmazás jelzi; csak két
  egymást követő hibás lekérdezés után, `app_health_failure_count`)
- nem érhető el az AcuSoft állapotjelentése (kritikus: hálózati hiba,
  érvénytelen token – HTTP 401, hiányzó token az alkalmazásban – HTTP 404,
  vagy hibás válasz; az ok a riasztásban szerepel)

Ha egy `apt-check` futás vagy egy kép vizsgálata sikertelen, a már meglévő
riasztás változatlanul megmarad (a türelmi idő nem indul újra); a riasztás csak
akkor oldódik fel magától, ha az adott funkciót kikapcsolod az agentben.

## Nyugtázás

Ha egy riasztásról tudsz, kattints a **Nyugtázás** gombra.

Nyugtázás után:

- a riasztás látható marad, „Nyugtázva · a hiba még fennáll” jelöléssel;
- az adatbázisban megmarad nyugtázottként;
- ha a probléma később ténylegesen megszűnik, a rendszer megoldottnak zárja;
- ha ugyanaz a probléma újra külön eseményként jelentkezik, újra megjelenhet.

A nyugtázás nem javítja meg a hibát, ezért nem jelöl egészségesnek egy továbbra
is hibás erőforrást.

## Email-értesítések

Belépés után nyisd meg az **Email-értesítések** fület. Add meg a címzettet,
kapcsold be a küldést, majd ments. Alapértelmezésben a kritikus riasztások és
a helyreállások küldhetők; a figyelmeztetések külön kapcsolhatók.
A beállítások az SQLite-adatbázisban maradnak, újraindítás után is érvényesek,
és nem függenek attól, hogy be vagy-e jelentkezve.

A **Teszt email küldése** az űrlapon szereplő címre küld, mentés nélkül.
A siker azt jelenti, hogy az SMTP-kiszolgáló elfogadta a levelet; a címzett
postaládáját és spam mappáját is ellenőrizni kell. Percenként legfeljebb három
teszt küldhető. Hibánál a felület jelzi, melyik beállítást kell ellenőrizni.

Az SMTP-kapcsolatot továbbra is a szerveren kell megadni a `server.yaml`
`smtp` részében: `enabled`, `address` (STARTTLS, jellemzően 587-es port),
`from`, `username`, és kezdeti `to`. A jelszó a `MONITOROZO_SMTP_PASSWORD`
környezeti változóval adható meg. Ezután indítsd újra a szervert.
A felületen mentett címzett felülírja a YAML `to` értékét.
Az SMTP-jelszó nem kerül a böngészőbe vagy az értesítési beállítások táblájába.

A kikapcsolt vagy kiszűrt értesítéseket a rendszer elnyomottként rögzíti,
nem sikeresen elküldöttként. A későbbi bekapcsolás nem küldi újra ezeket.
A valódi küldési hibák a meglévő háttérfolyamatban újrapróbálhatók.

## Telegram-értesítések

Az **Értesítések** fül alján a Telegram-értesítés az emailtől függetlenül
kapcsolható be. Beállítás:

1. A Telegramban írj a **@BotFather**-nek: `/newbot`, adj nevet a botnak, és
   másold be a kapott tokent a **Bot token** mezőbe.
2. Nyisd meg az új botot, és küldj neki bármilyen üzenetet (csoporthoz: add
   hozzá a botot a csoporthoz, és írj a csoportba).
3. Kattints a **Chat ID keresése** gombra, és válaszd ki a beszélgetést a
   listából. (Ha a botnak webhookja van, a keresés nem működik; ilyenkor a
   chat ID kézzel is beírható.)
4. **Próbaüzenet küldése**, majd kapcsold be, és **Beállítások mentése**.

A kritikus riasztások mindig mennek; a figyelmeztetések és a helyreállások
külön kapcsolhatók. A token titkosítva kerül az adatbázisba, a felület csak
annyit mutat, hogy „Beállítva”; cseréhez írd be az újat, törléshez jelöld be
„A tárolt token törlése” négyzetet. Ha a szerver `session_secret` értéke
megváltozik, a tokent újra meg kell adni. Ha a Telegram nem érhető el, a
szerver háromszor próbálkozik, de az email ettől függetlenül kimegy.

## Riasztási előzmények

A **Riasztási előzmények** a megoldott riasztásokat mutatja. Itt látszik:

- melyik agent érintett;
- milyen szabály miatt jött létre a riasztás;
- mikor indult;
- mikor oldódott meg.

## Agent ellenőrzése

Production szerveren:

```bash
sudo systemctl status monitorozo-agent --no-pager
sudo journalctl -u monitorozo-agent --since "10 minutes ago" --no-pager
```

Ha `401` vagy `403` hiba látszik, akkor a token vagy az `agent_id` nem egyezik a
monitoring szerver konfigurációjával.

## Server ellenőrzése

Monitoring szerveren:

```bash
sudo systemctl status monitorozo-server --no-pager
curl --fail http://127.0.0.1:8080/healthz
curl --fail http://127.0.0.1:8080/readyz
sudo journalctl -u monitorozo-server --since "10 minutes ago" --no-pager
```

Nginx ellenőrzés:

```bash
sudo nginx -t
curl -I https://monitor.acuwall.hu/
```

## Gyakori hibák

**Nem jelenik meg az agent**

Ellenőrizd:

```bash
sudo journalctl -u monitorozo-agent --since "10 minutes ago" --no-pager
```

Leggyakoribb ok: rossz token, rossz `agent_id`, HTTPS vagy tűzfal hiba.

**Belépés után too many login attempts**

Túl sok sikertelen belépési próbálkozás volt. Várj pár percet, vagy restartold:

```bash
sudo systemctl restart monitorozo-server
```

**HTTPS timeout**

Ellenőrizd a Lightsail firewallt:

```text
TCP 443 legyen nyitva
TCP 80 legyen nyitva a tanúsítvány megújításhoz
```

**Tanúsítvány hiba**

Ellenőrizd:

```bash
sudo certbot renew --dry-run
sudo nginx -t
```

## Biztonsági javaslatok

- A `8080` portot ne nyisd ki publikusan.
- Az agent tokent ne commitold Gitbe.
- Az `/etc/monitorozo/*.env` fájlok legyenek `0640` módban.
- A Docker check csak akkor legyen bekapcsolva, ha tényleg kell.
- A `docker.sock` elérés root-szintű jogosultságot jelent.
- SSH csak saját IP-ről vagy VPN-ről legyen nyitva.
