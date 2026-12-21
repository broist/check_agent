# Verziótörténet

Minden kiadásnál (verziócímke, pl. `v1.6.0`) ide kerül a változások rövid
leírása. A kiadási folyamat (.github/workflows/release.yml) az adott verzió
szakaszát teszi a GitHub-kiadás leírásába; a licenckiadó Monitorozó oldala
onnan mutatja. Formátum: `## X.Y.Z — ÉÉÉÉ-HH-NN`, alatta `- ` kezdetű sorok.

## 1.8.1 — 2026-12-21

- Új: az AcuSoft állapotjelentésének figyelése. Az agent percenként lekérdezi az alkalmazás `/api/monitor/health` végpontját (tokennel), és a gép részletező paneljén megjelenik minden ellenőrzés (adatbázis, háttérsor, ütemező, hibák stb.) színnel és üzenettel, az alkalmazás verziójával.
- Minden ellenőrzés külön riasztás: figyelmeztetés vagy kritikus, ahogy az alkalmazás jelzi, helyreálláskor értesítéssel. Egyetlen kiugrás nem riaszt: két egymást követő hibás lekérdezés kell (`app_health_failure_count`).
- Külön kritikus riasztás, ha az állapotjelentés nem érhető el (hálózati hiba, érvénytelen token, hiányzó beállítás az alkalmazásban, hibás válasz), az okkal együtt.
- A token csak a gép `agent.env` fájljában van (`MONITOROZO_APP_HEALTH_TOKEN`), sem a beállítófájlba, sem az adatbázisba, sem a naplóba nem kerül. Beállítás: `app_health` az `agent.yaml`-ban (README).
- Új: Telegram-értesítés az email mellett. Az Értesítések oldalon megadható a bot tokenje és a chat ID; a „Chat ID keresése” gomb listázza, ki írt mostanában a botnak, a „Próbaüzenet küldése” gomb kipróbálja. A figyelmeztetések és a helyreállások ugyanúgy kapcsolhatók, mint az emailnél.
- A bot tokenje titkosítva kerül az adatbázisba, a felület soha nem mutatja meg. Ha a Telegram nem érhető el, az email ettől függetlenül kimegy.
- Frissítésnél előbb a szervert kell frissíteni, utána az agenteket.

## 1.7.0 — 2026-12-14

- Biztonság: kötelező kétlépcsős azonosítás a felületen. A jelszó után egy hitelesítő alkalmazás (TOTP) 6 jegyű kódja is kell; csak jelszóval semmi nem érhető el.
- Az első belépéskor a jelszó után QR-kóddal be kell állítani a hitelesítő alkalmazást. A kulcs titkosítva kerül az adatbázisba.
- Egy kód csak egyszer használható, 5 hibás kód után újra a jelszó kell. Sikeres belépéskor új munkamenet-azonosító készül.
- Elveszett telefonhoz új parancs: `monitorozo-server reset-mfa` (a gépen). Leírás: docs/HASZNALAT_HU.md.

## 1.6.1 — 2026-12-11

- Biztonsági frissítés: a programok Go 1.27.5-tel készülnek (a Go 1.27.4 HTTP/2-kezelésének javított hibái). A v1.6.0 emiatt nem jelent meg, a tartalma ebben a kiadásban van.

- Új: a gépen kívüli (S3) mentések figyelése. Az `acusoft-mentes-*` vödröket magától felismeri, és mutatja a méretet, a mentéssorozatokat és a legutóbbi mentés idejét. Ha egy figyelt gép mentése 30 óránál régebbi, kritikus riasztást küld.
- A gépen kívüli mentések a költséglapon is megjelennek.
- Új: frissítés a licenckiadón keresztül (`monitorozo-frissito`). A licenckiadó Monitorozó oldalán kell kijelölni a célverziót. A gép 5 percen belül letölti a lefordított programot, ellenőrzi a licenckiadótól kapott lenyomatot, telepíti, és jelenti az eredményt. A gépen nem marad forráskód.
