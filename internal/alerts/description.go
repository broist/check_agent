package alerts

import (
	"fmt"
	"strings"

	"github.com/broist/check_agent/internal/model"
	"github.com/broist/check_agent/internal/storage"
)

type Description struct{ Title, Measurement, Action string }

// Display context comes from the latest report; the stored rule identity stays stable.
func WithReport(a storage.Alert, report model.Report) storage.Alert {
	a.Hostname = report.Hostname
	a.Target = a.Resource
	if a.RuleKey == "http_failed" || a.RuleKey == "tls_expiring" {
		for _, check := range report.HTTPChecks {
			if check.Name == a.Resource {
				a.Target = check.URL
				break
			}
		}
	}
	if a.RuleKey == RuleAppHealth || a.RuleKey == RuleAppHealthUnreachable {
		a = appHealthContext(a, report)
	}
	return a
}

func Describe(a storage.Alert) Description {
	if a.Target == "" {
		a.Target = a.Resource
	}
	percent := fmt.Sprintf("Mért érték: %.1f%% · küszöb: %.1f%%", a.Value, a.Threshold)
	switch a.RuleKey {
	case "cpu_high":
		return Description{"Tartósan magas CPU-terhelés", percent, "A megjelölt szerveren a top paranccsal azonosítsd a legtöbb CPU-t használó folyamatot. Ellenőrizd a terhelést és a folyamat naplóját."}
	case "memory_high":
		return Description{"Kevés szabad memória", percent, "A megjelölt szerveren ellenőrizd a free -h kimenetét, majd a top memória szerinti listáját. Vizsgáld meg a legnagyobb folyamatot és a memóriakorlátait."}
	case "disk_warning", "disk_critical", "disk":
		path := "'" + strings.ReplaceAll(a.Resource, "'", "'\"'\"'") + "'"
		return Description{"Megtelt vagy telítődő tárhely", percent, "Érintett csatolási útvonal: " + a.Resource + ". Ellenőrzés: df -h -- " + path + ". A nagy könyvtárak kereséséhez: sudo du -xhd1 -- " + path + ". A mérés a teljes fájlrendszerre vonatkozik; az érintett almappát ez az ellenőrzés azonosítja. Ellenőrizd a naplómegőrzést vagy bővítsd a tárhelyet."}
	case "agent_offline":
		return Description{"Nem érkezik adat a szerverről", fmt.Sprintf("Utolsó kapcsolat óta: %.0f másodperc · határ: %.0f másodperc", a.Value, a.Threshold), "Ellenőrizd, hogy a szerver elérhető-e. A szerveren futtasd: systemctl status monitorozo-agent és journalctl -u monitorozo-agent -n 50. Ellenőrizd az agent hálózati kapcsolatát a monitorozó szerverhez."}
	case "systemd_unavailable":
		return Description{"A szolgáltatás nem fut", "Szolgáltatás: " + a.Resource, "Ellenőrizd a megjelölt systemd egység állapotát és naplóját a systemctl status és journalctl -u parancsokkal. Újraindítás előtt keresd meg a leállás okát."}
	case "docker_stopped", "docker_unhealthy":
		return Description{"A konténer nem működik megfelelően", "Konténer: " + a.Resource, "Ellenőrizd a megjelölt konténert a docker inspect és docker logs parancsokkal, különösen a kilépési kódot és a healthcheck eredményét."}
	case "http_failed":
		return Description{"A webes végpont ellenőrzése sikertelen", fmt.Sprintf("Ellenőrzés: %s · HTTP-kód: %.0f (0: nem érkezett válasz)", a.Target, a.Value), "Ellenőrizd az érintett URL elérhetőségét a szerverről, az alkalmazás és a reverse proxy naplóit, valamint a DNS- és TLS-beállításokat."}
	case "tls_expiring":
		return Description{"A TLS-tanúsítvány hamarosan lejár", fmt.Sprintf("Hátralévő idő: %.1f nap · figyelmeztetési határ: %.1f nap", a.Value, a.Threshold), "Újítsd meg az érintett végpont tanúsítványát. Ellenőrizd az automatikus megújítás naplóját, majd a kiszolgált tanúsítvány lejárati dátumát."}
	case "security_updates_pending":
		return Description{"Biztonsági frissítések várnak telepítésre", fmt.Sprintf("Függő biztonsági frissítés: %.0f csomag · a türelmi idő (security_update_grace) letelt", a.Value), "A szerveren nézd meg a listát: apt list --upgradable, majd telepítsd: sudo apt-get update && sudo apt-get upgrade. Ha az unattended-upgrades be van kapcsolva, ellenőrizd a naplóját a /var/log/unattended-upgrades/ mappában, mert valami megakasztja az automatikus telepítést."}
	case "reboot_required":
		return Description{"Újraindítás szükséges", "A /run/reboot-required jelzés a türelmi időnél (reboot_required_grace) régebb óta fennáll.", "A telepített frissítések (például kernel vagy libc) csak újraindítás után lépnek életbe. Az érintett csomagok: cat /run/reboot-required.pkgs. Karbantartási ablakban indítsd újra a szervert: sudo reboot, majd ellenőrizd, hogy a szolgáltatások és konténerek elindultak."}
	case "vulnerability_critical":
		return Description{"Javítható kritikus sérülékenység a konténerképben", fmt.Sprintf("Kép: %s · javítható kritikus CVE: %.0f", a.Resource, a.Value), "Frissítsd a képet (docker pull az újabb címkére) vagy saját képnél az alapképet (Dockerfile FROM sora), építsd újra, majd telepítsd újra a konténert. A részletes lista: docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro aquasec/trivy:0.65.0 image --scanners vuln --severity CRITICAL --ignore-unfixed " + a.Resource}
	case "vulnerability_scan_stale":
		measurement := fmt.Sprintf("Utolsó CVE-vizsgálat óta: %.0f óra · határ: %.0f óra", a.Value, a.Threshold)
		if a.Value < 0 {
			measurement = fmt.Sprintf("Még nem készült CVE-vizsgálat · határ: %.0f óra", a.Threshold)
		}
		return Description{"Elavult vagy hiányzó CVE-vizsgálat", measurement, "Ellenőrizd az ütemezést és az utolsó futást: systemctl status monitorozo-cvescan.timer, journalctl -u monitorozo-cvescan -n 100. Kézi futtatás: sudo systemctl start monitorozo-cvescan.service. Ha a timer nincs engedélyezve: sudo systemctl enable --now monitorozo-cvescan.timer."}
	case "backup_stale":
		measurement := fmt.Sprintf("Mentéssorozat: %s · utolsó teljes mentés óta: %.0f óra · határ: %.0f óra", a.Resource, a.Value, a.Threshold)
		if a.Value < 0 {
			measurement = fmt.Sprintf("Mentéssorozat: %s · még nincs teljes mentés · határ: %.0f óra", a.Resource, a.Threshold)
		}
		return Description{"Elmaradt a gépen kívüli (S3) mentés", measurement, "A gépen nézd meg az állapotot: sudo acusoft offsite-status (a licenckiadónál: sudo licenckiado offsite-status), az időzítőt: systemctl list-timers | grep offsite, a naplót: journalctl -u acusoft-offsite -u construct-pro-offsite -u licenckiado-offsite -n 100. Kézi mentés: sudo acusoft offsite-backup. A licenckiadó felületén: Ügyfelek → ügyfél → Mentés fül (futások, ellenőrzés). Ha a mentés lefutott, de a vödörben nincs manifest.json, a feltöltés vagy a licenckiadó jelentése akadt el."}
	case "aws_budget_forecast":
		return Description{"Az AWS-költség várhatóan túllépi a havi keretet", fmt.Sprintf("Időszak: %s · várható hó végi összeg: %.2f USD · keret: %.2f USD", a.Target, a.Value, a.Threshold), "Nézd meg a monitorozó Költségek lapját: melyik szolgáltatás költsége nőtt (új gép, nagyobb csomag, pillanatképek, túllépett forgalom). A felesleges erőforrást állítsd le vagy töröld az AWS-konzolban."}
	case "aws_budget_exceeded":
		return Description{"Az AWS-költség elérte a havi keretet", fmt.Sprintf("Időszak: %s · eddigi költség: %.2f USD · keret: %.2f USD", a.Target, a.Value, a.Threshold), "Nézd meg a monitorozó Költségek lapját, és az AWS-konzolban (Billing → Bills) a részletes számlát. Ellenőrizd, nincs-e elfelejtett vagy váratlanul futó erőforrás."}
	case RuleAppHealth:
		measurement := "Ellenőrzés: " + a.Target
		if a.Target != a.Resource {
			measurement += " (" + a.Resource + ")"
		}
		if a.Detail != "" {
			measurement += " · " + a.Detail
		}
		return Description{appTitle(a.Application) + " állapotjelentése hibát jelez", measurement, appHealthAction(a.Resource)}
	case RuleAppHealthUnreachable:
		measurement := "Végpont: " + a.Target
		if a.Detail != "" {
			measurement += " · ok: " + a.Detail
		}
		return Description{"Az AcuSoft állapotjelentése nem érhető el", measurement, "Ellenőrizd, hogy az AcuSoft fut-e és elérhető-e a gépről (curl -sS -o /dev/null -w '%{http_code}' a végpontra). HTTP 401 esetén a gép /etc/monitorozo/agent.env fájljában lévő token nem egyezik az alkalmazásban beállítottal; HTTP 404 esetén az alkalmazásban nincs beállítva a figyelési token. Hibás JSON esetén nézd meg az alkalmazás naplóját."}
	case "test_telegram":
		return Description{"Tesztértesítés", "Ez a Monitorozó Telegram-értesítésének próbaüzenete.", "Nincs szükség beavatkozásra."}
	case "test_email":
		return Description{"Tesztértesítés", "Az SMTP-kiszolgáló elfogadta a tesztüzenetet.", "Nincs szükség beavatkozásra. Ez a Monitorozo email-beállításainak tesztje."}
	default:
		return Description{a.RuleKey, fmt.Sprintf("Mért érték: %.2f · küszöb: %.2f", a.Value, a.Threshold), "Ellenőrizd a megjelölt erőforrás állapotát és naplóit a szerveren."}
	}
}

// appTitle names the application in alert titles ("AcuSoft" by default).
func appTitle(app string) string {
	if app == "" || strings.EqualFold(app, "acusoft") {
		return "Az AcuSoft"
	}
	return "A(z) " + app
}
