#!/usr/bin/env bash
# ======================================================================
#  monitorozo-frissito — a monitorozó frissítése a licenckiadón keresztül.
#
#    monitorozo-frissito install --issuer URL   telepítés: gépazonosító + titok, időzítő (5 percenként)
#    monitorozo-frissito agent                  jelentkezés + a kijelölt frissítés végrehajtása (időzítő hívja)
#    monitorozo-frissito status                 gépazonosító, verziók, utolsó frissítés
#    monitorozo-frissito version                a frissítő verziója
#
#  Ugyanaz a menet, mint az AcuSoft-példányoknál: a licenckiadó (Monitorozó
#  oldal) csak kijelöli a célverziót; ez a frissítő 5 percenként jelentkezik,
#  és ha van teendő, a GitHub-kiadásból letölti a LEFORDÍTOTT programfájlokat,
#  a licenckiadótól kapott SHA-256 lenyomattal ellenőrzi őket, és a kiadás
#  update.sh-jával telepíti (mentés → csere → ellenőrzés → hiba esetén
#  visszaállás). Az eredményt visszajelenti. A gépen forráskód nem marad: a
#  letöltött fájlok a telepítés után törlődnek.
#
#  Az új gép a licenckiadón „jóváhagyásra vár” állapotban jelenik meg; amíg
#  ott nincs jóváhagyva, nem kap célverziót.
#
#  Beállítás: /etc/monitorozo/frissito.env (0600): ISSUER_URL, HOST_ID, HOST_SECRET.
# ======================================================================
set -euo pipefail

FRISSITO_VERSION="@VERSION@"
ENV_FILE="${MONITOROZO_FRISSITO_ENV:-/etc/monitorozo/frissito.env}"
STATE_DIR="${MONITOROZO_FRISSITO_STATE:-/var/lib/monitorozo-frissito}"
SELF=/usr/local/sbin/monitorozo-frissito
LOCK=/run/monitorozo-frissito.lock
# Egy sikertelen célverziót ennyi perc után próbál újra.
RETRY_MINUTES=60
# A monitorozó update.sh minden futása mentést hagy (a szervernél az egész
# adatbázist): ennyit tartunk meg összetevőnként.
KEEP_RELEASES=2

say()  { printf '==> %s\n' "$1"; }
die()  { printf 'HIBA: %s\n' "$1" >&2; exit 1; }
log()  { mkdir -p "$STATE_DIR"; printf '%s %s\n' "$(date -Is)" "$1" >> "$STATE_DIR/frissito.log"; }

semver_ok() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; }

need_root() { [ "$(id -u)" = 0 ] || die 'root-ként (sudo) futtasd.'; }

envget() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2-; }

arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *) die "Nem támogatott architektúra: $(uname -m)" ;;
    esac
}

# A gépen telepített összetevők (monitorszerver, ügynök).
components() {
    local c out=()
    for c in server agent; do
        if [ -x "/usr/local/bin/monitorozo-$c" ] && [ -f "/etc/systemd/system/monitorozo-$c.service" ]; then
            out+=("$c")
        fi
    done
    echo "${out[*]:-}"
}

# Egy összetevő futó verziója („monitorozo-agent v1.6.0 commit=… built=…”).
component_version() {
    local v
    v="$("/usr/local/bin/monitorozo-$1" -version 2>/dev/null | awk '{print $2}' | sed 's/^v//')" || true
    semver_ok "${v:-}" && echo "$v" || true
}

frissito_version() { semver_ok "$FRISSITO_VERSION" && echo "$FRISSITO_VERSION" || true; }

# JSON-kezelés python3-mal (minden Ubuntun megvan); a script az stdin-en jön.
py() { python3 -I -c "$1" "${@:2}"; }

# ---------------------------------------------------------------------------
# Jelentkezés: kimenet a licenckiadó JSON-válasza.
checkin() {
    local issuer host_id secret comps payload
    issuer="$(envget ISSUER_URL)"; host_id="$(envget HOST_ID)"; secret="$(envget HOST_SECRET)"
    [ -n "$issuer" ] && [ -n "$host_id" ] && [ -n "$secret" ] || die "Hiányos beállítás: $ENV_FILE (monitorozo-frissito install)"
    comps="$(components)"
    [ -n "$comps" ] || die 'Ezen a gépen nincs monitorozó-összetevő (/usr/local/bin/monitorozo-server|agent).'

    payload="$(HOST_ID="$host_id" HOST_SECRET="$secret" HOSTNAME_F="$(hostname -f 2>/dev/null || hostname)" \
        ARCH="$(arch)" COMPONENTS="$comps" \
        V_SERVER="$(component_version server)" V_AGENT="$(component_version agent)" V_FRISSITO="$(frissito_version)" \
        REPORT_FILE="$STATE_DIR/report.json" py '
import json, os
versions = {k: v for k, v in {"server": os.environ["V_SERVER"], "agent": os.environ["V_AGENT"], "frissito": os.environ["V_FRISSITO"]}.items() if v}
body = {
    "host_id": os.environ["HOST_ID"],
    "host_secret": os.environ["HOST_SECRET"],
    "hostname": os.environ["HOSTNAME_F"],
    "arch": os.environ["ARCH"],
    "components": os.environ["COMPONENTS"].split(),
    "versions": versions,
}
try:
    with open(os.environ["REPORT_FILE"]) as f:
        body["update"] = json.load(f)
except (OSError, ValueError):
    pass
print(json.dumps(body))
')"

    printf '%s' "$payload" | curl -fsS --max-time 30 -X POST "${issuer%/}/api/licenc/monitorozo/jelentkezes" \
        -H 'Content-Type: application/json' -H 'Accept: application/json' --data-binary @-
}

write_report() {
    mkdir -p "$STATE_DIR"
    STATUS="$1" FROM="$2" TO="$3" MESSAGE="${4:-}" py '
import json, os, datetime
r = {"status": os.environ["STATUS"], "from": os.environ["FROM"] or None, "to": os.environ["TO"] or None,
     "message": (os.environ["MESSAGE"] or None) and os.environ["MESSAGE"][:1000],
     "at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
print(json.dumps(r))
' > "$STATE_DIR/report.json.tmp"
    mv "$STATE_DIR/report.json.tmp" "$STATE_DIR/report.json"
}

# Időablak (ÓÓ:PP–ÓÓ:PP, éjfélen átnyúlhat); üresen: bármikor.
in_window() {
    local start="$1" end="$2" now
    [ -z "$start" ] || [ -z "$end" ] || [ "$start" = "$end" ] && return 0
    now="$(date +%H:%M)"
    if [[ "$start" < "$end" ]]; then
        [[ ! "$now" < "$start" ]] && [[ "$now" < "$end" ]]
    else
        [[ ! "$now" < "$start" ]] || [[ "$now" < "$end" ]]
    fi
}

# Régi mentések takarítása (az update.sh releases/ mappái), a legutóbbi KEEP_RELEASES marad.
prune_releases() {
    local dir
    for dir in /var/lib/monitorozo-server/releases /var/lib/monitorozo-agent/releases; do
        [ -d "$dir" ] || continue
        find "$dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null \
            | grep -E '^[0-9]{8}T[0-9]{6}Z$' | sort -r \
            | tail -n +$((KEEP_RELEASES + 1)) | while read -r old; do rm -rf "${dir:?}/$old"; done
    done
}

# ---------------------------------------------------------------------------
# A kijelölt verzió telepítése. $1 = a licenckiadó válasza (JSON).
apply_update() {
    local response="$1" target comps comp stage from rc out mode
    target="$(printf '%s' "$response" | py 'import json,sys; print(json.load(sys.stdin)["update"]["target_version"] or "")')"
    comps="$(components)"
    from="$(for comp in $comps; do component_version "$comp"; done | sort -u | paste -sd/ -)"

    stage="$STATE_DIR/staging"
    rm -rf "$stage"
    mkdir -p "$stage/bin" "$stage/scripts"
    chmod 700 "$stage"

    say "frissítés: ${from:-?} -> $target"
    log "frissítés indul: ${from:-?} -> $target"
    write_report folyamatban "$from" "$target"

    # Letöltés + lenyomat-ellenőrzés: minden fájl a licenckiadótól kapott SHA-256-tal.
    if ! printf '%s' "$response" | STAGE="$stage" py '
import hashlib, json, os, sys, urllib.request
files = json.load(sys.stdin)["update"]["files"]
stage = os.environ["STAGE"]
for name, f in files.items():
    if name.startswith("monitorozo-server-"):
        dest = os.path.join(stage, "bin", "monitorozo-server")
    elif name.startswith("monitorozo-agent-"):
        dest = os.path.join(stage, "bin", "monitorozo-agent")
    elif name == "monitorozo-update.sh":
        dest = os.path.join(stage, "scripts", "update.sh")
    elif name == "monitorozo-frissito":
        dest = os.path.join(stage, "monitorozo-frissito")
    else:
        continue
    req = urllib.request.Request(f["url"], headers={"User-Agent": "monitorozo-frissito"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    digest = hashlib.sha256(data).hexdigest()
    expected = f["sha256"]
    if digest != expected:
        sys.exit(name + ": a lenyomat nem egyezik (" + digest + " != " + expected + ")")
    with open(dest, "wb") as out:
        out.write(data)
    os.chmod(dest, 0o755)
'; then
        write_report sikertelen "$from" "$target" 'A letöltés vagy a lenyomat-ellenőrzés nem sikerült.'
        rm -rf "$stage"
        log "frissítés sikertelen (letöltés/lenyomat): $target"
        return 1
    fi

    case "$comps" in
        "server agent") mode=all ;;
        server) mode=server ;;
        agent) mode=agent ;;
        *) mode="" ;;
    esac
    [ -n "$mode" ] || { write_report sikertelen "$from" "$target" "Ismeretlen összetevők: $comps"; rm -rf "$stage"; return 1; }

    set +e
    out="$(cd "$stage" && sh scripts/update.sh "$mode" 2>&1)"
    rc=$?
    set -e
    printf '%s\n' "$out" >> "$STATE_DIR/frissito.log"

    if [ "$rc" = 0 ]; then
        # A frissítő maga is a kiadás része: az új (ellenőrzött) változatra cseréljük.
        if [ -s "$stage/monitorozo-frissito" ] && bash -n "$stage/monitorozo-frissito" 2>/dev/null; then
            install -m 0755 "$stage/monitorozo-frissito" "$SELF"
        fi
        prune_releases
        write_report sikeres "$from" "$target"
        log "frissítés sikeres: $target"
    elif printf '%s' "$out" | grep -q 'Update failed; restoring'; then
        write_report visszaallitva "$from" "$target" \
            "A(z) $target nem indult el rendesen; visszaállítva az előző verzióra. $(printf '%s' "$out" | grep -viE '^\s*$|restoring' | tail -2 | tr '\n' ' ')"
        log "frissítés visszaállítva: $target"
    else
        write_report sikertelen "$from" "$target" "$(printf '%s' "$out" | tail -3 | tr '\n' ' ')"
        log "frissítés sikertelen: $target"
    fi
    rm -rf "$stage"
    [ "$rc" = 0 ]
}

# Most kell-e frissíteni: jóváhagyva, van célverzió, valamelyik összetevő
# (vagy a frissítő) eltér tőle, időablakon belül, és nem most bukott el.
due() {
    local response="$1" target start end comp v last_status last_to last_at
    read -r target start end < <(printf '%s' "$response" | py '
import json, sys
d = json.load(sys.stdin)
u = d.get("update") or {}
ok = d.get("approved") and u.get("target_version") and u.get("files")
print(u["target_version"] if ok else "-", u.get("window_start") or "-", u.get("window_end") or "-")
')
    [ "$target" != "-" ] && semver_ok "$target" || return 1
    [ "$start" = "-" ] && start=""
    [ "$end" = "-" ] && end=""
    in_window "$start" "$end" || return 1

    local differs=1
    for comp in $(components); do
        v="$(component_version "$comp")"
        [ "$v" = "$target" ] || differs=0
    done
    [ "$(frissito_version)" = "$target" ] || differs=0
    [ "$differs" = 0 ] || return 1

    # Ugyanerre a célverzióra az előző próba elbukott: RETRY_MINUTES-ig nem próbáljuk újra.
    if [ -f "$STATE_DIR/report.json" ]; then
        read -r last_status last_to last_at < <(py '
import json, sys
try:
    r = json.load(open(sys.argv[1]))
except Exception:
    r = {}
print(r.get("status") or "-", r.get("to") or "-", r.get("at") or "-")
' "$STATE_DIR/report.json")
        if [ "$last_to" = "$target" ] && { [ "$last_status" = sikertelen ] || [ "$last_status" = visszaallitva ]; }; then
            local age
            age=$(( ($(date +%s) - $(date -d "$last_at" +%s 2>/dev/null || echo 0)) / 60 ))
            [ "$age" -ge "$RETRY_MINUTES" ] || return 1
        fi
    fi
    return 0
}

# ---------------------------------------------------------------------------
cmd_agent() {
    need_root
    exec 9>"$LOCK"
    flock -n 9 || exit 0

    local response
    response="$(checkin)" || { log 'a licenckiadó nem érhető el'; exit 0; }
    printf '%s\n' "$response" > "$STATE_DIR/plan.json"

    if due "$response"; then
        apply_update "$response" || true
        # Az eredmény azonnal megy (nem csak 5 perc múlva).
        checkin > "$STATE_DIR/plan.json" 2>/dev/null || true
    fi
}

cmd_install() {
    need_root
    local issuer=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --issuer) issuer="${2:-}"; shift 2 ;;
            *) die "Ismeretlen kapcsoló: $1" ;;
        esac
    done
    for c in curl python3 flock systemctl sha256sum; do
        command -v "$c" >/dev/null 2>&1 || die "Hiányzik: $c"
    done
    [ -n "$(components)" ] || die 'Ezen a gépen nincs monitorozó-összetevő.'

    install -d -o root -g root -m 0755 /etc/monitorozo
    install -d -o root -g root -m 0700 "$STATE_DIR"
    if [ -f "$ENV_FILE" ]; then
        say "Meglévő beállítás marad: $ENV_FILE (gépazonosító: $(envget HOST_ID))"
        [ -z "$issuer" ] || sed -i "s|^ISSUER_URL=.*|ISSUER_URL=$issuer|" "$ENV_FILE"
    else
        [[ "$issuer" =~ ^https:// ]] || die 'Add meg a licenckiadó címét: --issuer https://licenc.acuwall.hu'
        umask 077
        {
            echo "ISSUER_URL=$issuer"
            echo "HOST_ID=$(cat /proc/sys/kernel/random/uuid)"
            echo "HOST_SECRET=$(head -c 32 /dev/urandom | sha256sum | cut -d' ' -f1)"
        } > "$ENV_FILE"
        chmod 600 "$ENV_FILE"
    fi

    if [ "$(readlink -f "$0")" != "$SELF" ]; then
        install -m 0755 "$0" "$SELF"
    fi

    cat > /etc/systemd/system/monitorozo-frissito.service <<EOF
[Unit]
Description=Monitorozó: jelentkezés a licenckiadónál és a kijelölt frissítés végrehajtása
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$SELF agent
EOF
    cat > /etc/systemd/system/monitorozo-frissito.timer <<'EOF'
[Unit]
Description=Monitorozó frissítő (5 percenként)

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now monitorozo-frissito.timer >/dev/null
    say 'Időzítő bekapcsolva: monitorozo-frissito.timer (5 percenként).'

    if checkin > "$STATE_DIR/plan.json"; then
        say "Jelentkezett a licenckiadónál. Gépazonosító: $(envget HOST_ID)"
        say 'A licenckiadó Monitorozó oldalán hagyd jóvá a gépet, utána jelölhető ki célverzió.'
    else
        die 'A licenckiadó nem érhető el (vagy elutasította a jelentkezést).'
    fi
}

cmd_status() {
    local c
    echo "Frissítő:     v$(frissito_version)"
    echo "Licenckiadó:  $(envget ISSUER_URL)"
    echo "Gépazonosító: $(envget HOST_ID)"
    for c in $(components); do echo "$c:$(printf '%*s' $((13 - ${#c})) '')v$(component_version "$c")"; done
    echo "Időzítő:      $(systemctl is-active monitorozo-frissito.timer 2>/dev/null || true)"
    echo "Utolsó terv:  $(cat "$STATE_DIR/plan.json" 2>/dev/null | py 'import json,sys; d=json.load(sys.stdin); u=d.get("update") or {}; print(("jóváhagyva" if d.get("approved") else "jóváhagyásra vár") + ", cél: " + str(u.get("target_version")))' 2>/dev/null || echo -)"
    echo "Utolsó frissítés: $(cat "$STATE_DIR/report.json" 2>/dev/null || echo -)"
}

case "${1:-}" in
    agent)   shift; cmd_agent "$@" ;;
    install) shift; cmd_install "$@" ;;
    status)  shift; cmd_status "$@" ;;
    version) echo "$FRISSITO_VERSION" ;;
    *) sed -n '3,9p' "$0" | sed 's/^#  \{0,1\}//'; exit 2 ;;
esac
