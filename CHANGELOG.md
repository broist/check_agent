# Verziótörténet

Minden kiadásnál (verziócímke, pl. `v1.6.0`) ide kerül a változások rövid
leírása. A kiadási folyamat (.github/workflows/release.yml) az adott verzió
szakaszát teszi a GitHub-kiadás leírásába; a licenckiadó Monitorozó oldala
onnan mutatja. Formátum: `## X.Y.Z — ÉÉÉÉ-HH-NN`, alatta `- ` kezdetű sorok.

## 1.6.1 — 2026-12-11

- Biztonsági frissítés: a programok Go 1.27.5-tel készülnek (a Go 1.27.4 HTTP/2-kezelésének javított hibái). A v1.6.0 emiatt nem jelent meg, a tartalma ebben a kiadásban van.

- Új: a gépen kívüli (S3) mentések figyelése. Az `acusoft-mentes-*` vödröket magától felismeri, és mutatja a méretet, a mentéssorozatokat és a legutóbbi mentés idejét. Ha egy figyelt gép mentése 30 óránál régebbi, kritikus riasztást küld.
- A gépen kívüli mentések a költséglapon is megjelennek.
- Új: frissítés a licenckiadón keresztül (`monitorozo-frissito`). A licenckiadó Monitorozó oldalán kell kijelölni a célverziót. A gép 5 percen belül letölti a lefordított programot, ellenőrzi a licenckiadótól kapott lenyomatot, telepíti, és jelenti az eredményt. A gépen nem marad forráskód.
