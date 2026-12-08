#!/usr/bin/env bash
# NightWarden agent pro Linux: jednou denně pošle seznam nainstalovaných balíčků do NightWarden.
# Nic neinstaluje ani nemění, jen čte (dpkg-query / rpm / apk, /etc/os-release, uname, /proc, příznak restartu,
# needrestart -b / needs-restarting -r, když jsou nainstalované) a posílá přes HTTPS.
#
#   Instalace (root):   curl -fsSL https://SERVER/agent/nightwarden-agent.sh | sudo bash -s -- install --url https://SERVER
#                       klíč se zeptá na terminálu /dev/tty (bez echa; stdin je při `curl | bash` sám skript), nebo
#                       --key-file /root/nw-key (0600, ne symlink), nebo NW_AGENT_KEY, když už běžíš jako root (sudo
#                       proměnné zahazuje; `sudo NW_AGENT_KEY=… bash` by dal klíč do argumentů sudo);
#                       --key-file - čte klíč / jednorázový token ze stdin (1.5.0, staženým skriptem);
#                       --key pcve_… dál funguje, ale zůstane v historii a v `ps`
#                       volitelně --ca /cesta/k/ca.pem (vlastní certifikační autorita, např. Caddy v domácí síti)
#                       volitelně --interval 4h|12h|1d|7d (#290, jak často se hlásit; výchozí 1d = denně)
#   Četnost (1.3.0):    sudo nightwarden-agent configure --interval 12h   (změní plánování, konfigurace zůstane)
#   Kontejnery (1.7.0): sudo nightwarden-agent configure --containers     (--no-containers vypne; výchozí vypnuto)
#                       --containers=all i zastavené kontejnery (1.13.1, výchozí jen běžící)
#                       obsah obrazů (1.13.2): jen čtení souborů běžícího kontejneru (/proc/<pid>/root), nic se
#                       nekopíruje; --containers-copy povolí dočasnou kopii obrazu na disku (image save, syft, trivy)
#                       pro obrazy bez běžícího kontejneru, --containers-max-gb N její limit (výchozí 2)
#                       co by se poslalo: nightwarden-agent payload --containers   (kontejnery, porty, Compose; nic neodešle)
#                       Docker / rootový Podman: jen čtení (ps, inspect, image inspect), žádné exec / run / pull.
#   Ruční odeslání:     sudo nightwarden-agent run
#   Aktualizace:        sudo nightwarden-agent update   (stáhne agenta ze serveru z konfigurace, atomicky nahradí)
#                       sudo nightwarden-agent update --sha256 <hash>   (#210: jen se shodným SHA-256, např. z Release)
#   Co by se poslalo:   nightwarden-agent payload       (nic neodešle)
#   Offline (1.2.0):    nightwarden-agent run --output /srv/nw-reports/host-20261115.json[.gz]
#                       stejné hlášení do souboru místo odeslání (bez sítě, bez tajemství klíče: jen jeho prefix);
#                       bez instalace: bash nightwarden-agent.sh run --output FILE --key-prefix a1b2c3d4
#   Offline instalace:  sudo bash nightwarden-agent.sh install --offline --dir /srv/nw-reports --key-file /root/nw-key
#                       denně zapíše <host>-<datum>.json do složky (0600 root); nahrání: Import vulnerabilities
#                       → NightWarden offline report, nebo relay skript nightwarden-relay.sh na stroji s přístupem ven
#   Automatické aktualizace (#623, výchozí vypnuto): install … --auto-update[=remote] [--auto-update-delay 0–14]
#                       nebo sudo nightwarden-agent configure --auto-update on|off|remote [--auto-update-delay N];
#                       jen podepsané verze, N dní po vydání (výchozí 3), návrat ke staré verzi, když nová neprojde
#                       `nightwarden-agent selftest`
#   Služby (1.16.0):    běžící služby a naslouchající porty (jen čtení: systemctl, ss, /proc/<pid>/exe, balíček
#                       binárky; bez adres a domovských adresářů), výchozí zapnuto; configure --no-services vypne,
#                       install … --no-services hned při instalaci
#   Nastavení (1.17.0): sshd_config + Include (PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords; bloky
#                       Match se neposuzují) – součást sekce služeb, vypíná se s ní
#   Java (1.18.0):      knihovny z pom.properties v .jar / .war / .ear (i vnořené: Spring Boot, WEB-INF/lib) pod
#                       /opt, /srv, /usr/local, /usr/share/java, /var/lib, /var/www jako Maven group:artifact; jen čte
#                       (ZIP v paměti, python3), bez /home a /root; configure --no-java / install … --no-java vypne
#   Aplikace (1.19.0):  ručně instalované aplikace (Nextcloud, WordPress + pluginy, Drupal, Joomla, MediaWiki, Moodle,
#                       phpMyAdmin, Roundcube, Zabbix frontend, GitLab, Grafana, Jenkins) podle souboru s verzí pod
#                       /opt, /srv, /usr/local, /var/www; jen čte, nic nespouští; configure --no-apps vypne
#   Hardware (1.20.0):  výrobce, model, BIOS (verze, datum) a deska z /sys/class/dmi/id, příznak virtuálního stroje;
#                       sériová čísla ani UUID ne; configure --no-hardware vypne
#   Binárky (1.21.0):   Go (buildinfo + verze Go), Rust (cargo auditable), .NET (*.deps.json), conda (conda-meta) –
#                       jen čtení souborů, nic se nespouští; configure --no-binaries vypne
#   Runtime (1.22.0):   Python, Node.js, PHP, Java (JDK mimo distribuci) a .NET nainstalované mimo balíčky – verze ze
#                       souborů (hlavičky, „release“, adresáře), nic se nespouští; vypíná se s binárkami
#   Databáze (1.23.0):  PostgreSQL, MySQL / MariaDB a RabbitMQ mimo balíčky – verze z hlaviček a adresářů pod
#                       /usr/local a /opt, nic se nespouští; vypíná se s binárkami
#   Stroj (1.24.0):     stav ochran CPU (/sys/…/cpu/vulnerabilities), výrobce / model / mikrokód CPU, moduly DKMS a zdroje
#                       balíčků (apt / yum: jen hostname, suite, trusted / gpgcheck / enabled); configure --no-host-checks
#   Webserver (1.25.0): zapnuté moduly Apache (LoadModule) / nginx (load_module) a rozšíření PHP (conf.d/*.ini) jen
#                       z konfigurace, rozšíření z PECL s verzí z registru pear; vypíná se s --no-apps
#   Hypervizor (1.26.0): hosté Proxmox VE (VM, LXC) a libvirt z konfigurace – jméno, OS, onboot, šablona, běží;
#                       bez popisů, disků, MAC a cloud-init; configure --no-hypervisor
#   NAS (1.27.0):       Synology DSM (verze + balíčky z /var/packages) a QNAP (QTS + QPKG) – jen názvy a verze;
#                       vypíná se s --no-apps
#   Odinstalace:        sudo nightwarden-agent uninstall
#
# Závislosti: bash, curl, awk (a správce balíčků distribuce). Konfigurace /etc/nightwarden-agent.conf (jen root).
set -euo pipefail
umask 077

AGENT_VERSION="1.27.0"
CONF="${PCVE_CONF:-/etc/nightwarden-agent.conf}"
INTERVALS="4h 12h 1d 7d"  # #290: povolené četnosti hlášení (server zná stejný seznam, core.agent.INTERVALS)
DEFAULT_INTERVAL="1d"
BIN="${PCVE_BIN:-/usr/local/sbin/nightwarden-agent}"  # PCVE_BIN jen pro testy
UNIT="nightwarden-agent"
ROOT="${PCVE_ROOT:-}"  # jen pro testy: kořen pro /etc/systemd, /etc/cron.d a /run/systemd
LEGACY="project-cve-agent"  # dřívější název (Project CVE): instalace ho nahradí

die() { echo "nightwarden-agent: $*" >&2; exit 1; }

# --------------------------------------------------------------------------- JSON (bez jq)

# Řetězec -> JSON (uvozovky, zpětná lomítka, řídicí znaky)
jstr() {
  printf '%s' "$1" | awk 'BEGIN { ORS = "" } {
    gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); gsub(/\t/, " "); gsub(/[\001-\037\177]/, "")
    if (NR > 1) print " "; print } END { if (NR == 0) print "" }' | { printf '"'; cat; printf '"'; }
}

# TSV "jméno<TAB>zdrojový balíček<TAB>verze" -> JSON pole balíčků; $1 = dpkg / rpm / apk
packages_json() {
  awk -F '\t' -v src_kind="$1" 'BEGIN { ORS = ""; print "["; n = 0 }
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[\001-\037\177]/, "", s); return s }
    $1 != "" && $3 != "" {
      if (n++) print ","
      kind = ($4 != "") ? $4 : src_kind  # 1.12.0: 4. sloupec = druh (pypi / npm / gem / composer)
      print "{\"name\":\"" esc($1) "\",\"version\":\"" esc($3) "\",\"source\":\"" kind "\""
      if ($2 != "" && $2 != $1) print ",\"src\":\"" esc($2) "\""
      print "}"
    }
    END { print "]" }'
}

# --------------------------------------------------------------------------- sběr dat (jen čtení)

os_release_value() {  # ID / VERSION_ID / PRETTY_NAME / ID_LIKE / *_CODENAME z /etc/os-release
  local file="${PCVE_TEST_OS_RELEASE:-/etc/os-release}"
  [ -r "$file" ] || file=/usr/lib/os-release
  [ -r "$file" ] || return 0
  sed -n "s/^$1=//p" "$file" | head -n1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}

# Výstup správce balíčků jako TSV jméno<TAB>zdroj<TAB>verze; vypíše na stderr použitý formát
collect_packages() {
  local fmt="${PCVE_TEST_FORMAT:-}"
  if [ -n "${PCVE_TEST_PKGS:-}" ]; then
    raw() { cat "$PCVE_TEST_PKGS"; }  # testy: uložený výstup místo spuštění příkazu
  else
    raw() { :; }
    if command -v dpkg-query >/dev/null 2>&1; then
      fmt=dpkg
      raw() { dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${source:Package}\t${Version}\n' 2>/dev/null; }
    elif command -v pacman >/dev/null 2>&1; then
      fmt=pacman  # 1.11.0 (#579): Arch Linux – `pacman -Q` = „jméno verze“
      raw() { pacman -Q 2>/dev/null; }
    elif command -v rpm >/dev/null 2>&1; then
      fmt=rpm
      # #347 (1.6.0): verze s epochou (1:3.0.7-27.el9) jako v opravách OSV; bez epochy jen verze-release
      # 1.11.0 (#579): i zdrojový balíček (SOURCERPM) – Mageia / Fedora vedou opravy podle zdrojových jmen
      raw() { rpm -qa --qf '%{NAME}\t%{SOURCERPM}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' 2>/dev/null; }
    elif command -v apk >/dev/null 2>&1; then
      fmt=apk
      raw() { apk list -I 2>/dev/null; }
    fi
  fi
  echo "$fmt" >&2
  case "$fmt" in
    dpkg)  # jen nainstalované (ii), bez architektury v názvu (libc6:amd64)
      raw | awk -F '\t' '$1 ~ /^ii/ { split($2, a, ":"); print a[1] "\t" $3 "\t" $4 }' ;;
    rpm)  # zdroj „openssl-3.0.7-27.el9.src.rpm“ -> „openssl“ (bez verze a release); „(none)“ = bez zdroje
      raw | awk -F '\t' '$1 != "" && $1 != "gpg-pubkey" {
          src = $2; if (!sub(/\.(no)?src\.rpm$/, "", src)) src = ""
          n = split(src, p, "-"); s = ""
          if (n >= 3) { s = p[1]; for (i = 2; i <= n - 2; i++) s = s "-" p[i] }
          print $1 "\t" s "\t" $3 }' ;;
    pacman)  # „openssl 3.4.0-1“
      raw | awk 'NF == 2 && $1 ~ /^[A-Za-z0-9@._+-]+$/ { print $1 "\t\t" $2 }' ;;
    apk)  # busybox-1.36.1-r29 x86_64 {busybox} (GPL-2.0-only) [installed]
      raw | awk '{ n = split($1, p, "-"); if (n < 3) next
                   ver = p[n-1] "-" p[n]; name = p[1]; for (i = 2; i <= n - 2; i++) name = name "-" p[i]
                   origin = $3; gsub(/[{}]/, "", origin); print name "\t" origin "\t" ver }' ;;
  esac
}

# --------------------------------------------------------------------------- balíčky mimo distribuci (1.12.0)
# #579 bod 6: systémové pip / npm -g / gem / composer JEN ze souborů metadat – žádný pip, npm, gem ani composer se
# nespouští (načítají pluginy a konfiguraci). Pevné cesty, nejvýš LANG_MAX záznamů na zdroj, timeout na celé čtení.
# Výstup: jméno<TAB><TAB>verze<TAB>druh. PCVE_TEST_ROOT = kořen pro testy (fixtures se strukturou adresářů).
LANG_MAX=2000

lang_root() { printf '%s' "${PCVE_TEST_ROOT:-}"; }

lang_pip() {  # *.dist-info: jen balíčky, které nainstaloval pip / uv (INSTALLER), ne správce balíčků distribuce
  local r d m inst
  r="$(lang_root)"
  for d in "$r"/usr/lib/python3*/site-packages "$r"/usr/local/lib/python3*/site-packages \
           "$r"/usr/local/lib/python3*/dist-packages; do
    [ -d "$d" ] || continue
    for m in "$d"/*.dist-info/METADATA; do
      [ -f "$m" ] && [ ! -L "$m" ] || continue
      inst="$(head -c 64 "${m%/METADATA}/INSTALLER" 2>/dev/null | head -n1)"
      case "$inst" in pip|uv) ;; *) continue ;; esac
      head -n 40 "$m" | awk -F ': ' '$1 == "Name" && n == "" { n = $2 } $1 == "Version" && v == "" { v = $2 }
        END { gsub(/\r/, "", n); gsub(/\r/, "", v); if (n != "" && v != "") print tolower(n) "\t\t" v "\tpypi" }'
    done
  done | head -n "$LANG_MAX"
}

lang_npm() {  # globální moduly: jméno z adresáře (i @scope/jméno), verze z package.json
  local r d p name ver
  r="$(lang_root)"
  for d in "$r"/usr/lib/node_modules "$r"/usr/local/lib/node_modules; do
    [ -d "$d" ] || continue
    for p in "$d"/*/package.json "$d"/@*/*/package.json; do
      [ -f "$p" ] && [ ! -L "$p" ] || continue
      name="${p#"$d"/}"; name="${name%/package.json}"
      [ "$name" = "npm" ] && continue  # samotné npm patří k Node.js
      ver="$(head -c 65536 "$p" | tr '\n' ' ' | sed -n 's/^[^{]*{.*"version"[[:space:]]*:[[:space:]]*"\([0-9][^"]*\)".*$/\1/p' | head -n1)"
      [ -n "$ver" ] && printf '%s\t\t%s\tnpm\n' "$name" "$ver"
    done
  done | head -n "$LANG_MAX"
}

lang_gem() {  # specifications/<jméno>-<verze>[-platforma].gemspec – jen názvy souborů, gemspec se nenačítá
  local r d
  r="$(lang_root)"
  for d in "$r"/usr/lib/ruby/gems/*/specifications "$r"/var/lib/gems/*/specifications \
           "$r"/usr/local/lib/ruby/gems/*/specifications "$r"/usr/share/gems/specifications; do
    [ -d "$d" ] || continue
    ls -1 "$d" 2>/dev/null | sed -n 's/\.gemspec$//p'
  done | awk '{ if (match($0, /-[0-9]/)) { name = substr($0, 1, RSTART - 1); rest = substr($0, RSTART + 1)
                 split(rest, a, "-"); print name "\t\t" a[1] "\tgem" } }' | head -n "$LANG_MAX"
}

lang_composer() {  # globální composer: vendor/composer/installed.json (jméno + verze, bez spouštění)
  local r f
  r="$(lang_root)"
  for f in "$r"/root/.config/composer/vendor/composer/installed.json "$r"/root/.composer/vendor/composer/installed.json; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    head -c 4194304 "$f" | awk '
      /"name"[[:space:]]*:/ { if (match($0, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) { s = substr($0, RSTART, RLENGTH)
          sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); name = s } }
      /"version"[[:space:]]*:/ { if (name != "" && match($0, /"version"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
          s = substr($0, RSTART, RLENGTH); sub(/^"version"[[:space:]]*:[[:space:]]*"v?/, "", s); sub(/"$/, "", s)
          if (name ~ /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/) print name "\t\t" s "\tcomposer"; name = "" } }'
  done | head -n "$LANG_MAX"
}

# 1.13.0 (#579 bod 6, varianta A): snap a flatpak – jen inventář (server je nepáruje, data zranitelností pro ně nejsou).
# Opět jen soubory metadat (snap / flatpak se nespouští), jen systémové instalace, ne ~/.local/share/flatpak.
lang_snap() {  # /snap/<jméno>/current/meta/snap.yaml: version (+ type – base / os / snapd / gadget / kernel ne)
  local r d y
  r="$(lang_root)"
  for d in "$r"/snap "$r"/var/lib/snapd/snap; do
    [ -d "$d" ] || continue
    for y in "$d"/*/current/meta/snap.yaml; do
      [ -f "$y" ] || continue
      head -c 8192 "$y" | awk -v dir="${y%/current/meta/snap.yaml}" '
        /^name:/ { n = $2 } /^version:/ { v = $2 } /^type:/ { t = $2 }
        END { gsub(/["\047\r]/, "", n); gsub(/["\047\r]/, "", v); gsub(/["\047\r]/, "", t)
              if (n == "") { n = dir; sub(/.*\//, "", n) }
              if (t ~ /^(base|os|core|snapd|gadget|kernel)$/) exit
              # obsahové snapy s knihovnami pro jiné snapy (type: app) – šum v inventáři (review #600)
              if (n ~ /^(gnome-[0-9]|kde-frameworks-|mesa-)/ || n == "gtk-common-themes") exit
              if (n ~ /^[a-z0-9][a-z0-9-]*$/ && v != "") print n "\t\t" v "\tsnap" }'
    done
  done | sort -u | head -n "$LANG_MAX"
}

lang_flatpak() {  # /var/lib/flatpak/app/<id>/current/active/files/share/metainfo/<id>.(metainfo|appdata).xml: první <release version>
  local r a id m f ver
  r="$(lang_root)"
  for a in "$r"/var/lib/flatpak/app/*/current/active; do
    [ -d "$a" ] || continue
    id="${a%/current/active}"; id="${id##*/}"
    case "$id" in *[!A-Za-z0-9._-]*|'') continue ;; esac
    f=""
    for m in "$a/files/share/metainfo/$id.metainfo.xml" "$a/files/share/metainfo/$id.appdata.xml" \
             "$a/files/share/appdata/$id.appdata.xml"; do
      [ -f "$m" ] && { f="$m"; break; }
    done
    [ -n "$f" ] || continue
    # ve specifikaci AppStream jsou <release> od nejnovějšího; verze jen bezpečné znaky
    ver="$(head -c 262144 "$f" | tr '\n' ' ' | grep -o '<release[^>]*version="[^"]*"' | head -n1 \
           | sed -n 's/.*version="\([0-9A-Za-z][0-9A-Za-z.+~_-]*\)".*/\1/p')"
    [ -n "$ver" ] && printf '%s\t\t%s\tflatpak\n' "$id" "$ver"
  done | head -n "$LANG_MAX"
}

# #678 (1.18.0): Java knihovny v .jar / .war / .ear – jen META-INF/maven/<group>/<artifact>/pom.properties (přesné
# jméno group:artifact pro OSV Maven). Archiv se čte jako ZIP v paměti (python3 zipfile, jen standardní knihovna), nic
# se nerozbaluje na disk ani nespouští. Pevné kořeny bez /home a /root, jen jeden souborový systém (-xdev), symlinky
# se nenásledují. Limity: archiv do 256 MB, vnořený do 64 MB (hloubka 2), 3000 archivů, LANG_MAX knihoven, 50 s.
# Bez python3 se nic nehlásí. Vypnutí: configure --no-java.
lang_maven() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 -I - "$(lang_root)" "$LANG_MAX" <<'PY'
import io, os, re, stat, sys, time, zipfile
root, max_libs = sys.argv[1], int(sys.argv[2])
dirs = ("/opt", "/srv", "/usr/local", "/usr/share/java", "/var/lib", "/var/www")
skip = ("/home", "/root", "/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker", "/var/lib/containers")
deadline, archives, seen = time.monotonic() + 50, 0, set()
ok = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
okv = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,100}$")

def props(data):
    out = {}
    for line in data.decode("utf-8", "replace").splitlines()[:200]:
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out

def scan(z, depth):
    for info in z.infolist()[:20000]:
        n = info.filename
        if n.startswith("META-INF/maven/") and n.endswith("/pom.properties") and info.file_size < 65536:
            p = props(z.read(info))
            g, a, v = p.get("groupId", ""), p.get("artifactId", ""), p.get("version", "")
            if ok.match(g) and ok.match(a) and okv.match(v) and (g, a, v) not in seen and len(seen) < max_libs:
                seen.add((g, a, v))
                print(f"{g}:{a}\t\t{v}\tmaven")
        elif depth < 2 and n.endswith((".jar", ".war")) and 0 < info.file_size <= 64 << 20:  # fat-jar, .war, .ear
            try:
                scan(zipfile.ZipFile(io.BytesIO(z.read(info))), depth + 1)
            except Exception:
                pass

for d in dirs:
    top = root + d
    try:
        dev = os.lstat(top).st_dev
    except OSError:
        continue
    for cur, subdirs, files in os.walk(top):
        rel = cur[len(root):] or "/"
        subdirs[:] = [s for s in subdirs if not (rel.rstrip("/") + "/" + s).startswith(skip)]
        for f in files:
            if time.monotonic() > deadline or archives >= 3000 or len(seen) >= max_libs:
                sys.exit(0)
            if not f.endswith((".jar", ".war", ".ear")):
                continue
            path = os.path.join(cur, f)
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_dev != dev or st.st_size > 256 << 20:
                    continue
                archives += 1
                with zipfile.ZipFile(path) as z:
                    scan(z, 0)
            except Exception:
                continue
PY
}

# #678 bod 2 (1.19.0): ručně nainstalované aplikace pod /opt, /srv, /usr/local, /var/www podle souboru s verzí (pevná
# tabulka v webapp_one). Jen čte prvních 64 KiB souboru (nic se nespouští, PHP se neinterpretuje), find -xdev bez
# symlinků, hloubka 6. Výstup: id<TAB><TAB>verze<TAB>webapp (bez cest). Vypnutí: configure --no-apps.
APPS_MAX=200
WP_PLUGINS_MAX=500

webapp_ver() {  # $1 = soubor, $2 = sed výraz pro verzi -> verze (jen bezpečné znaky)
  head -c 65536 "$1" 2>/dev/null | sed -n "$2" | head -n 1 | grep -E '^[0-9][0-9A-Za-z.+~_-]{0,40}$' || true
}

webapp_one() {  # $1 = soubor se signaturou -> řádky id<TAB><TAB>verze<TAB>webapp
  local f="$1" v root p slug n=0
  case "$f" in
    */wp-includes/version.php)
      v="$(webapp_ver "$f" "s/^[[:space:]]*\\\$wp_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'wordpress\t\t%s\twebapp\n' "$v"
      root="${f%/wp-includes/version.php}"
      for p in "$root"/wp-content/plugins/*/; do
        [ -d "$p" ] && [ ! -L "${p%/}" ] || continue
        slug="$(basename "$p")"
        printf '%s' "$slug" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,80}$' || continue
        [ -f "$p$slug.php" ] && [ ! -L "$p$slug.php" ] || continue
        v="$(webapp_ver "$p$slug.php" 's/^[[:space:]*]*Version:[[:space:]]*\([^[:space:]]*\).*/\1/p')"
        [ -n "$v" ] && printf 'wordpress-plugin:%s\t\t%s\twebapp\n' "$slug" "$v"
        n=$((n + 1)); [ "$n" -lt "$WP_PLUGINS_MAX" ] || break
      done ;;
    */core/lib/Drupal.php)
      v="$(webapp_ver "$f" "s/.*const VERSION[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'drupal\t\t%s\twebapp\n' "$v" ;;
    */includes/Defines.php)
      v="$(webapp_ver "$f" "s/.*'MW_VERSION',[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'mediawiki\t\t%s\twebapp\n' "$v" ;;
    */libraries/classes/Version.php)
      v="$(webapp_ver "$f" "s/.*const VERSION[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'phpmyadmin\t\t%s\twebapp\n' "$v" ;;
    */libraries/src/Version.php)
      v="$(head -c 65536 "$f" 2>/dev/null | sed -n 's/.*const \(MAJOR\|MINOR\|PATCH\)_VERSION[[:space:]]*=[[:space:]]*\([0-9]*\);.*/\2/p' | head -n 3 | paste -sd. -)"
      printf '%s' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' && printf 'joomla\t\t%s\twebapp\n' "$v" ;;
    */program/include/iniset.php)
      v="$(webapp_ver "$f" "s/.*'RCMAIL_VERSION',[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'roundcube\t\t%s\twebapp\n' "$v" ;;
    */include/defines.inc.php)
      v="$(webapp_ver "$f" "s/.*'ZABBIX_VERSION',[[:space:]]*'\([^']*\)'.*/\1/p")"
      [ -n "$v" ] && printf 'zabbix-frontend\t\t%s\twebapp\n' "$v" ;;
    */embedded/service/gitlab-rails/VERSION)
      v="$(webapp_ver "$f" '1s/^\([0-9][^[:space:]]*\).*/\1/p')"
      [ -n "$v" ] && printf 'gitlab\t\t%s\twebapp\n' "$v" ;;
    */VERSION)
      root="${f%/VERSION}"
      if [ -f "$root/bin/grafana" ] || [ -f "$root/bin/grafana-server" ]; then
        v="$(webapp_ver "$f" '1s/^v\{0,1\}\([0-9][^[:space:]]*\).*/\1/p')"
        [ -n "$v" ] && printf 'grafana\t\t%s\twebapp\n' "$v"
      fi ;;
    */version.php)
      if head -c 65536 "$f" 2>/dev/null | grep -q 'OC_VersionString'; then
        v="$(webapp_ver "$f" "s/.*\\\$OC_VersionString[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p")"
        [ -n "$v" ] && printf 'nextcloud\t\t%s\twebapp\n' "$v"
      elif head -c 65536 "$f" 2>/dev/null | grep -q 'MOODLE_INTERNAL'; then
        v="$(webapp_ver "$f" "s/^[[:space:]]*\\\$release[[:space:]]*=[[:space:]]*'\([0-9][0-9.]*\).*/\1/p")"
        [ -n "$v" ] && printf 'moodle\t\t%s\twebapp\n' "$v"
      fi ;;
    */jenkins.war)
      command -v python3 >/dev/null 2>&1 || return 0
      v="$(python3 -I -c 'import sys, zipfile
try:
    m = zipfile.ZipFile(sys.argv[1]).read("META-INF/MANIFEST.MF").decode("utf-8", "replace")
except Exception:
    sys.exit(0)
for line in m.splitlines():
    if line.startswith("Jenkins-Version:"):
        print(line.split(":", 1)[1].strip())
        break' "$f" 2>/dev/null | grep -E '^[0-9][0-9A-Za-z.+~_-]{0,40}$' || true)"
      [ -n "$v" ] && printf 'jenkins\t\t%s\twebapp\n' "$v" ;;
  esac
  return 0
}

lang_webapps() {
  local r base f
  r="$(lang_root)"
  for base in /opt /srv /usr/local /var/www; do
    [ -d "$r$base" ] || continue
    find "$r$base" -xdev -maxdepth 6 -type f \( -path '*/wp-includes/version.php' -o -path '*/core/lib/Drupal.php' \
      -o -path '*/includes/Defines.php' -o -path '*/libraries/classes/Version.php' -o -path '*/libraries/src/Version.php' \
      -o -path '*/program/include/iniset.php' -o -path '*/include/defines.inc.php' -o -name VERSION -o -name version.php \
      -o -name jenkins.war \) 2>/dev/null
  done | grep -Ev '/(node_modules|vendor|wp-content)/' | head -n 5000 | while IFS= read -r f; do webapp_one "$f"; done |
    sort -u | head -n "$((APPS_MAX + WP_PLUGINS_MAX))"
}

# #678 bod 3 (1.21.0): samostatné binárky Go (buildinfo, i verze Go = stdlib) a Rust (jen cargo auditable, sekce
# .dep-v0) v /usr/local/{bin,sbin}, /opt, /srv; .NET (*.deps.json -> NuGet) a conda (conda-meta/*.json) pod /opt, /srv,
# /var/www, /usr/local. Jen čtení přes python3 -I (mmap, ELF sekce) – nic se nespouští. Bez /home a /root, jeden FS,
# symlinky ne, binárka do 256 MB, nejvýš 300 binárek a LANG_MAX položek, 50 s. Vypnutí: configure --no-binaries.
lang_binaries() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 -I - "$(lang_root)" "$LANG_MAX" <<'PY'
import json, mmap, os, re, stat, struct, sys, time, zlib
root, max_items = sys.argv[1], int(sys.argv[2])
skip = ("/home", "/root", "/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/docker", "/var/lib/containers")
deadline, seen, files = time.monotonic() + 50, set(), 0
OK = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._~/+@-]{0,200}$")
OKV = re.compile(r"^[0-9][0-9A-Za-z.+_~-]{0,80}$")

def emit(name, ver, kind):
    ver = ver[1:] if kind == "go" and ver.startswith("v") else ver
    if OK.match(name) and OKV.match(ver) and (kind, name, ver) not in seen and len(seen) < max_items:
        seen.add((kind, name, ver))
        print(f"{name}\t\t{ver}\t{kind}")

def walk(top, depth):
    base = root + top
    try:
        dev = os.lstat(base).st_dev
    except OSError:
        return
    for cur, dirs, names in os.walk(base):
        rel = cur[len(root):] or "/"
        if rel.count("/") - top.count("/") >= depth:
            dirs[:] = []
        dirs[:] = [d for d in dirs if not (rel.rstrip("/") + "/" + d).startswith(skip)]
        for n in names:
            p = os.path.join(cur, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_dev == dev:
                yield p, n, st

def elf_sections(m):
    """ELF64/32 little-endian -> {název sekce: (offset, velikost)}"""
    if m[:4] != b"\x7fELF" or m[5] != 1:
        return {}
    is64 = m[4] == 2
    if is64:
        shoff, = struct.unpack_from("<Q", m, 0x28); shentsize, shnum, shstrndx = struct.unpack_from("<HHH", m, 0x3A)
    else:
        shoff, = struct.unpack_from("<I", m, 0x20); shentsize, shnum, shstrndx = struct.unpack_from("<HHH", m, 0x2E)
    if not shoff or shnum > 4096 or shstrndx >= shnum:
        return {}
    def sh(i):
        o = shoff + i * shentsize
        if is64:
            name, _t, _f, _a, off, size = struct.unpack_from("<IIQQQQ", m, o)
        else:
            name, _t, _f, _a, off, size = struct.unpack_from("<IIIIII", m, o)
        return name, off, size
    _, stroff, strsize = sh(shstrndx)
    out = {}
    for i in range(shnum):
        name, off, size = sh(i)
        end = m.find(b"\0", stroff + name, stroff + strsize)
        out[m[stroff + name:end].decode("ascii", "replace")] = (off, size)
    return out

def varint(b, i):
    n = shift = 0
    while True:
        c = b[i]; i += 1
        n |= (c & 0x7F) << shift
        if not c & 0x80:
            return n, i
        shift += 7
        if shift > 35:
            raise ValueError

def binary(path):
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            secs = elf_sections(m)
            if ".dep-v0" in secs:  # Rust cargo auditable: zlib JSON se seznamem crates
                off, size = secs[".dep-v0"]
                if size < (8 << 20):
                    data = json.loads(zlib.decompress(m[off:off + size], bufsize=1 << 20)[: 16 << 20])
                    for p in data.get("packages", [])[:2000]:
                        if p.get("source") == "crates.io":
                            emit(str(p.get("name", "")), str(p.get("version", "")), "cargo")
            off = secs.get(".go.buildinfo", (None, 0))[0]
            at = off if off is not None and m[off:off + 14] == b"\xff Go buildinf:" else -1
            if at < 0 or not m[at + 15] & 2:  # jen formát Go >= 1.18 (inline řetězce)
                return
            i = at + 32
            ln, i = varint(m, i)
            go = m[i:i + ln].decode("utf-8", "replace"); i += ln
            ln, i = varint(m, i)
            mod = m[i:i + ln][16:-16].decode("utf-8", "replace")
        finally:
            m.close()
    if go.startswith("go"):
        emit("stdlib", go[2:].split(" ")[0], "go")
    last = None
    for line in mod.splitlines()[:5000]:
        parts = line.split("\t")
        if parts[0] in ("mod", "dep") and len(parts) >= 3:
            last = parts[1]
            if parts[2] != "(devel)":
                emit(parts[1], parts[2], "go")
        elif parts[0] == "=>" and last and len(parts) >= 3:  # replace: platí verze náhrady
            emit(last, parts[2], "go")

# Go / Rust: spustitelné soubory mimo balíčky distribuce
for top, depth in (("/usr/local/bin", 1), ("/usr/local/sbin", 1), ("/opt", 4), ("/srv", 4)):
    for p, n, st in walk(top, depth):
        if time.monotonic() > deadline or files >= 300:
            break
        if not st.st_mode & 0o111 or st.st_size < 64 or st.st_size > (256 << 20):
            continue
        files += 1
        try:
            binary(p)
        except Exception:
            continue
# .NET: *.deps.json aplikací (balíčky NuGet)
for top in ("/opt", "/srv", "/var/www", "/usr/local"):
    for p, n, st in walk(top, 5):
        if time.monotonic() > deadline:
            break
        if not n.endswith(".deps.json") or st.st_size > (4 << 20):
            continue
        try:
            libs = json.loads(open(p, "rb").read()).get("libraries", {})
        except Exception:
            continue
        for key, lib in list(libs.items())[:3000]:
            if isinstance(lib, dict) and lib.get("type") == "package" and "/" in key:
                name, ver = key.split("/", 1)
                emit(name, ver, "nuget")
# conda: conda-meta/*.json (jen inventář – OSV conda nemá)
for top in ("/opt", "/usr/local"):
    for p, n, st in walk(top, 5):
        if time.monotonic() > deadline:
            break
        if not (n.endswith(".json") and os.path.basename(os.path.dirname(p)) == "conda-meta") or st.st_size > (1 << 20):
            continue
        try:
            meta = json.loads(open(p, "rb").read())
        except Exception:
            continue
        emit(str(meta.get("name", "")), str(meta.get("version", "")), "conda")
PY
}

# #678 bod 4 (1.22.0): běhová prostředí mimo balíčky distribuce – jen soubory s verzí, nic se nespouští: Python
# (include/python3.*/patchlevel.h), Node.js (include/node/node_version.h), PHP (include/php/main/php_version.h) pod
# /usr/local a /opt, Java (soubor „release“ JDK v /usr/lib/jvm a /opt; sestavení distribucí ne – hlásí je balíčky),
# .NET (shared/Microsoft.{NETCore,AspNetCore}.App/<verze> v /usr/share/dotnet, /opt/dotnet, /usr/local/share/dotnet).
# Výstup: runtime<TAB><TAB>verze<TAB>runtime (bez cest). Vypíná se s binárkami (configure --no-binaries).
lang_runtimes() {
  local r f v d n impl key
  r="$(lang_root)"
  rt_ok() { printf '%s' "$1" | grep -Eq '^[0-9][0-9A-Za-z._+-]{0,40}$'; }
  for f in $(find "$r/usr/local" "$r/opt" -xdev -maxdepth 5 -type f \( -path '*/include/python3*/patchlevel.h' \
             -o -path '*/include/node/node_version.h' -o -path '*/include/php/main/php_version.h' \) 2>/dev/null | head -n 100); do
    case "$f" in
      */patchlevel.h) v="$(head -c 65536 "$f" | sed -n 's/^#define[[:space:]]*PY_VERSION[[:space:]]*"\([^"+]*\).*/\1/p' | head -n1)"; n=python ;;
      */node_version.h) v="$(head -c 65536 "$f" | sed -n 's/^#define[[:space:]]*NODE_\(MAJOR\|MINOR\|PATCH\)_VERSION[[:space:]]*\([0-9]*\).*/\2/p' | head -n3 | paste -sd. -)"; n=nodejs ;;
      */php_version.h) v="$(head -c 65536 "$f" | sed -n 's/^#define[[:space:]]*PHP_VERSION[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"; n=php ;;
    esac
    rt_ok "$v" && printf '%s\t\t%s\truntime\n' "$n" "$v"
  done
  for f in "$r"/usr/lib/jvm/*/release "$r"/opt/*/release "$r"/opt/*/*/release; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    v="$(head -c 65536 "$f" | sed -n 's/^JAVA_VERSION="\([^"]*\)".*/\1/p' | head -n1)"
    impl="$(head -c 65536 "$f" | sed -n 's/^IMPLEMENTOR="\([^"]*\)".*/\1/p' | head -n1)"
    case "$impl" in
      "Eclipse Adoptium"*|"Eclipse Foundation"*) key=temurin ;;
      Amazon*) key=corretto ;;
      Azul*) key=zulu ;;
      "Oracle Corporation"*) key=oracle ;;
      Debian*|Ubuntu*|"Private Build"*|"Red Hat"*|"N/A"|"") continue ;;  # sestavení distribuce = balíček
      *) key=other ;;
    esac
    rt_ok "$v" && printf 'java:%s\t\t%s\truntime\n' "$key" "$v"
  done
  for d in "$r"/usr/share/dotnet "$r"/opt/dotnet "$r"/usr/local/share/dotnet; do
    [ -d "$d/shared" ] && [ ! -L "$d" ] || continue
    for f in "$d"/shared/Microsoft.NETCore.App/* "$d"/shared/Microsoft.AspNetCore.App/*; do
      [ -d "$f" ] || continue
      v="$(basename "$f")"; n=dotnet
      case "$f" in */Microsoft.AspNetCore.App/*) n=aspnetcore ;; esac
      rt_ok "$v" && printf '%s\t\t%s\truntime\n' "$n" "$v"
    done
  done | head -n 50
}

# #678 bod 5 (1.23.0): databáze a fronty mimo balíčky – jen soubory s verzí, nic se nespouští: PostgreSQL
# (include/pg_config.h nebo include/postgresql/pg_config.h), MySQL / MariaDB (include/mysql/mysql_version.h,
# docs/INFO_BIN), RabbitMQ (adresář rabbitmq_server-<verze>) pod /usr/local a /opt. Redis a MongoDB mimo balíčky
# verzi neprozradí bez spuštění – nehlásí se. Výstup jako lang_runtimes (source=runtime). Vypíná se s binárkami.
lang_databases() {
  local r f v n
  r="$(lang_root)"
  db_ok() { printf '%s' "$1" | grep -Eq '^[0-9][0-9A-Za-z._+-]{0,40}$'; }
  find "$r/usr/local" "$r/opt" -xdev -maxdepth 6 -type f \( -name pg_config.h -o -name mysql_version.h -o -name INFO_BIN \) 2>/dev/null |
    grep -v -e "^$r/home/" -e "^$r/root/" | head -n 50 | while IFS= read -r f; do
    v=""; n=""
    case "$f" in
      */pg_config.h) v="$(head -c 65536 "$f" | sed -n 's/^#define[[:space:]]*PG_VERSION[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' | head -n1)"; n=postgresql ;;
      */mysql_version.h)
        v="$(head -c 65536 "$f" | sed -n 's/^#define[[:space:]]*MYSQL_SERVER_VERSION[[:space:]]*"\([0-9][0-9.]*\)\(-MariaDB\)\{0,1\}.*/\1\2/p' | head -n1)"
        case "$v" in *-MariaDB) v="${v%-MariaDB}"; n=mariadb ;; *) n=mysql ;; esac ;;
      */INFO_BIN)
        v="$(head -c 65536 "$f" | sed -n 's/^MySQL source \([0-9][0-9.]*\).*/\1/p' | head -n1)"; n=mysql ;;
    esac
    db_ok "$v" && printf '%s\t\t%s\truntime\n' "$n" "$v"
  done
  for f in "$r"/usr/local/rabbitmq_server-* "$r"/opt/rabbitmq_server-* "$r"/opt/rabbitmq/rabbitmq_server-*; do
    [ -d "$f" ] && [ ! -L "$f" ] || continue
    v="${f##*/rabbitmq_server-}"
    db_ok "$v" && printf 'rabbitmq\t\t%s\truntime\n' "$v"
  done
}

collect_lang_packages() {
  { lang_pip; lang_npm; lang_gem; lang_composer; lang_snap; lang_flatpak; } 2>/dev/null
  return 0
}

# --------------------------------------------------------------------------- kernel, restart, služby (1.1.0)

# Řádky ze stdin -> JSON pole řetězců (nejvýš $1 položek, jen znaky $2; ostatní řádky se vynechají)
json_list() {
  awk -v max="$1" -v ok="$2" 'BEGIN { ORS = ""; print "["; n = 0 }
    $0 ~ ok && n < max { if (n++) print ","; print "\"" $0 "\"" }
    END { print "]" }'
}

# Verze balíčku běžícího kernelu -> "verze<TAB>balíček" (nic, když ji nejde zjistit). $1 = ID a ID_LIKE z os-release
#   Debian: uname -v "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)"          -> 6.1.76-1        linux
#   Ubuntu: /proc/version_signature "Ubuntu 5.15.0-91.101-generic 5.15.131"        -> 5.15.0-91.101   linux (aws -> linux-aws)
#   RHEL / Alma / Rocky / Oracle / Fedora: uname -r "5.14.0-362.8.1.el9_3.x86_64"  -> 5.14.0-362.8.1.el9_3 kernel
#   openEuler (1.10.0, #579): uname -r "5.10.0-182.0.0.95.oe2203sp3.x86_64"     -> 5.10.0-182.0.0.95.oe2203sp3 kernel
#   Alpine: uname -r "6.6.14-0-lts"                                                -> 6.6.14-r0       linux-lts
kernel_package() {
  local ids="$1" release="$2" uv="$3" sig="$4"
  case " $ids " in
    *" ubuntu "*)
      # verze až po pomlčku před flavourem (HWE: 6.8.0-45.45~22.04.1-generic); balíček jen jako záloha, server bere
      # variantu ze zdrojového balíčku linux-image-<uname -r>
      printf '%s\n' "$sig" | awk '{ v = $2; if (match(v, /^[0-9][0-9.]*-[0-9][^-]*-/)) {
          ver = substr(v, 1, RLENGTH - 1); fl = substr(v, RLENGTH + 1); split(ver, n, ".")
          base = (fl ~ /^generic/) ? "linux" : (fl ~ /^lowlatency/) ? "linux-lowlatency" : "linux-" fl
          if (ver ~ /~[0-9]+\.[0-9]+/) base = ((base == "linux") ? "linux-hwe" : base "-hwe") "-" n[1] "." n[2]
          print ver "\t" base } }' ;;
    *" debian "*|*" raspbian "*)
      printf '%s\n' "$uv" | sed -n 's/.* Debian \([0-9][^ ]*\) .*/\1\tlinux/p' | head -n1 ;;
    *" alpine "*)
      printf '%s\n' "$release" | sed -n 's/^\([0-9][0-9.]*\)-\([0-9][0-9]*\)-\([a-z0-9]*\)$/\1-r\2\tlinux-\3/p' ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" almalinux "*|*" rocky "*|*" ol "*|*" amzn "*|*" openEuler "*|*" openeuler "*)
      printf '%s\n' "$release" | awk '{ v = $0; sub(/\.(x86_64|aarch64|ppc64le|s390x|i686)(\+[a-z0-9]+)?$/, "", v)
          if (v != $0) print v "\t" (v ~ /uek/ ? "kernel-uek" : "kernel") }' ;;
  esac
}

# Restart: "true<TAB>důvod" / "false<TAB>důvod" / "null<TAB>" (neví: server porovná běžící a nainstalovaný kernel)
reboot_state() {
  local dir="${PCVE_TEST_RUN_DIR:-/var/run}" rc
  if [ -e "$dir/reboot-required" ]; then printf 'true\treboot-required\n'; return; fi
  # 1.10.0 (#579): SUSE – zypper po aktualizaci jádra / knihoven založí /run/reboot-needed
  if [ -e "$dir/reboot-needed" ]; then printf 'true\treboot-needed\n'; return; fi
  if [ -n "${PCVE_TEST_NEEDS_RESTARTING:-}" ]; then
    rc="$PCVE_TEST_NEEDS_RESTARTING"
  elif command -v needs-restarting >/dev/null 2>&1; then  # dnf-utils / yum-utils: 1 = restart potřeba
    rc=0; timeout 120 needs-restarting -r >/dev/null 2>&1 || rc=$?
  elif [ -n "${PCVE_TEST_ZYPPER_RC:-}" ] || command -v zypper >/dev/null 2>&1; then
    # 1.10.0 (#579): SUSE – `zypper needs-rebooting` jen čte; 102 = restart potřeba, 0 = ne
    rc="${PCVE_TEST_ZYPPER_RC:-}"
    if [ -z "$rc" ]; then rc=0; timeout 120 zypper --non-interactive --quiet needs-rebooting >/dev/null 2>&1 || rc=$?; fi
    case "$rc" in
      0) printf 'false\tzypper\n' ;;
      102) printf 'true\tzypper\n' ;;
      *) printf 'null\t\n' ;;
    esac
    return
  else
    printf 'null\t\n'; return
  fi
  case "$rc" in
    0) printf 'false\tneeds-restarting\n' ;;
    1) printf 'true\tneeds-restarting\n' ;;
    *) printf 'null\t\n' ;;
  esac
}

# 1.10.0 (#579): živé záplaty jádra. Aktivní moduly z /sys/kernel/livepatch (obecné rozhraní jádra: Ubuntu Livepatch,
# kpatch u RHEL, kernel-livepatch u SUSE) a u Ubuntu stav klienta Livepatch jako JSON (jen čtení, max 64 KiB) –
# seznam opravených CVE z něj vybírá server (core.livepatch), ať jde opravit bez nové verze agenta.
livepatch_active() {
  local dir="${PCVE_TEST_LIVEPATCH_DIR:-/sys/kernel/livepatch}" d
  [ -d "$dir" ] || return 0
  for d in "$dir"/*/; do
    [ -r "${d}enabled" ] && [ "$(cat "${d}enabled" 2>/dev/null)" = "1" ] && basename "$d"
  done
  return 0
}

livepatch_status() {
  if [ -n "${PCVE_TEST_LIVEPATCH_JSON:-}" ]; then head -c 65536 "$PCVE_TEST_LIVEPATCH_JSON"
  elif command -v canonical-livepatch >/dev/null 2>&1; then
    timeout 30 canonical-livepatch status --format=json 2>/dev/null | head -c 65536
  fi | livepatch_minimize
  return 0
}

# 1.12.0 (review #589): ze stavu Livepatch jen pole Status[…] (whitelist) – zbytek dokumentu (identifikátory stroje,
# účtu, tier…) se neposílá. Hranice pole se hledají počítáním závorek mimo řetězce (popis opravy může „[“ obsahovat).
livepatch_minimize() {
  tr '\n' ' ' | awk '{
    i = index($0, "\"Status\""); if (!i) exit
    s = substr($0, i + 8); j = index(s, "["); if (!j) exit
    pre = substr(s, 1, j - 1); if (pre !~ /^[[:space:]]*:[[:space:]]*$/) exit
    s = substr(s, j); depth = 0; instr = 0; esc = 0
    for (k = 1; k <= length(s); k++) {
      c = substr(s, k, 1)
      if (instr) { if (esc) esc = 0; else if (c == "\\") esc = 1; else if (c == "\"") instr = 0; continue }
      if (c == "\"") instr = 1
      else if (c == "[") depth++
      else if (c == "]") { depth--; if (depth == 0) { printf "{\"Status\":%s}", substr(s, 1, k); exit } }
    }
  }'
}

# Služby se starými knihovnami po aktualizaci: jen když je needrestart nainstalovaný (nic se neinstaluje)
services_restart() {
  if [ -n "${PCVE_TEST_NEEDRESTART:-}" ]; then cat "$PCVE_TEST_NEEDRESTART"
  elif command -v needrestart >/dev/null 2>&1; then timeout 120 needrestart -b 2>/dev/null || true
  fi | sed -n 's/^NEEDRESTART-SVC: *//p'
}

# Poslední start (UTC, ISO 8601) z /proc/uptime
last_boot() {
  local up now
  up="$(cut -d' ' -f1 "${PCVE_TEST_UPTIME:-/proc/uptime}" 2>/dev/null | cut -d. -f1)" || return 0
  case "$up" in ''|*[!0-9]*) return 0 ;; esac
  now="${PCVE_TEST_NOW:-$(date +%s)}"
  date -u -d "@$((now - up))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true
}

host_name() {
  local host
  host="${PCVE_TEST_HOSTNAME:-$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)}"
  printf '%s' "${host%%.*}"
}

machine_id() {
  printf '%s' "${PCVE_TEST_MACHINE_ID:-$(cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true)}"
}

# --------------------------------------------------------------------------- běžící služby (#611, 1.16.0)
# Jen čtení stavu: systemctl (jednotky, zapnuté po startu, ExecStart / MainPID), ss (naslouchající porty), binárka
# procesu z /proc/<pid>/exe a balíček binárky (dpkg -S / rpm -qf / apk). Neposílá se adresa (jen „do sítě“ /
# „jen lokálně“), ani cesty v domovských adresářích. Vypnutí: configure --no-services. Limity: 500 položek, 20 s.
SVC_MAX=500
SVC_PROC="${PCVE_PROC:-/proc}"   # PCVE_PROC jen testy

svc_scope() {  # adresa ze ss -> network / local
  local a="${1%\%*}"; a="${a#[}"; a="${a%]}"
  case "$a" in 127.*|::1|localhost|::ffff:127.*) echo local ;; *) echo network ;; esac
}

svc_pkg_of() {  # stdin: cesty binárek -> "cesta<TAB>balíček" (jen co správce balíčků zná)
  local paths=() p alt
  while IFS= read -r p; do [ -n "$p" ] && paths+=("$p"); done
  [ "${#paths[@]}" -gt 0 ] || return 0
  if command -v dpkg >/dev/null 2>&1; then
    for p in "${paths[@]}"; do
      alt="$p"; case "$p" in /usr/*) alt="${p#/usr}" ;; *) alt="/usr$p" ;; esac  # usrmerge: /sbin vs /usr/sbin
      dpkg -S "$p" "$alt" 2>/dev/null | awk -v want="$p" -F ': ' 'NF >= 2 { split($1, a, ", "); print want "\t" a[1]; exit }'
    done
  elif command -v rpm >/dev/null 2>&1; then
    for p in "${paths[@]}"; do
      rpm -qf --qf '%{NAME}\n' "$p" 2>/dev/null | head -n 1 | awk -v want="$p" '/^[A-Za-z0-9]/ && !/ / { print want "\t" $0 }'
    done
  elif command -v apk >/dev/null 2>&1; then
    for p in "${paths[@]}"; do
      apk info --who-owns "$p" 2>/dev/null | awk -v want="$p" '/ is owned by / { n = $NF; sub(/-[0-9].*$/, "", n); print want "\t" n }'
    done
  fi
}

svc_collect() {  # -> "U<TAB>jednotka<TAB>active<TAB>sub<TAB>enabled<TAB>binárka<TAB>mainpid" a "L<TAB>proto<TAB>scope<TAB>port<TAB>pid<TAB>proces<TAB>binárka<TAB>kontejner"
  local units enabled line pid exe ctr
  if command -v systemctl >/dev/null 2>&1 &&
     units="$(systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null)" && [ -n "$units" ]; then
    enabled="$(systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null || true)"
    # běžící, zapnuté a vypnuté po startu (ne statické / maskované / instance šablon)
    { printf '%s\n' "$units" | awk '$1 ~ /\.service$/ { print "A\t" $1 "\t" $3 "\t" $4 }'
      printf '%s\n' "$enabled" | awk '$1 ~ /\.service$/ { print "E\t" $1 "\t" $2 }'; } |
      awk -F '\t' '$1 == "E" { st[$2] = $3; next } { act[$2] = $3; sub_[$2] = $4; order[++n] = $2 }
        END { for (i = 1; i <= n; i++) { u = order[i]; e = (u in st) ? st[u] : "unknown"
                if (act[u] == "active" || e == "enabled") { print u "\t" act[u] "\t" sub_[u] "\t" e; seen[u] = 1 } }
              # i vypnuté (disabled): balíček je nainstalovaný, služba neběží – nižší váha nálezů (#611)
              for (u in st) if ((st[u] == "enabled" || st[u] == "disabled") && !(u in seen) && u !~ /@\.service$/)
                print u "\tinactive\tdead\t" st[u] }' |
      head -n "$SVC_MAX" >"$SVC_TMP/units"
    cut -f1 "$SVC_TMP/units" | grep -E '^[A-Za-z0-9@._:-]+\.service$' | xargs -r -n 100 systemctl show -p Id -p ExecStart -p MainPID 2>/dev/null |
      awk -v RS= -F '\n' '{ id = bin = pid = ""   # blok jedné jednotky (pořadí vlastností dává systemctl, ne -p)
             for (i = 1; i <= NF; i++) {
               if ($i ~ /^Id=/) id = substr($i, 4)
               else if ($i ~ /^MainPID=/) pid = substr($i, 9)
               else if ($i ~ /^ExecStart=/ && match($i, /path=[^ ;]+/)) bin = substr($i, RSTART + 5, RLENGTH - 5) }
             # systemd 256+: ExecStart bez adresáře (path=systemd-tmpfiles) – pevná vyhledávací cesta systemd;
             # jen bezpečné jméno (do test -x nesmí nic jiného)
             if (bin != "" && bin !~ /^\// && bin ~ /^[A-Za-z0-9._+-]+$/) {
               n = split("/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin", d, " "); r = ""
               for (j = 1; j <= n && r == ""; j++) if (system("test -x \047" d[j] "/" bin "\047") == 0) r = d[j] "/" bin
               bin = r }
             if (id != "") print id "\t" bin "\t" pid }' >"$SVC_TMP/show"
    awk -F '\t' 'NR == FNR { b[$1] = $2; p[$1] = $3; next } { print "U\t" $1 "\t" $2 "\t" $3 "\t" $4 "\t" b[$1] "\t" p[$1] }' \
      "$SVC_TMP/show" "$SVC_TMP/units"
  fi
  command -v ss >/dev/null 2>&1 || return 0
  ss -H -ltnup 2>/dev/null | head -n "$SVC_MAX" | while IFS= read -r line; do
    read -r -a f <<<"$line"
    [ "${#f[@]}" -ge 5 ] || continue
    local proto="${f[0]}" addr="${f[4]}" port name
    port="${addr##*:}"; addr="${addr%:*}"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || continue
    pid="$(printf '%s' "$line" | sed -n 's/.*users:(("[^"]*",pid=\([0-9]*\).*/\1/p')"
    name="$(printf '%s' "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | tr -cd 'A-Za-z0-9._:@-' | cut -c1-64)"
    exe=""; ctr=0
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
      exe="$(readlink "$SVC_PROC/$pid/exe" 2>/dev/null || true)"; exe="${exe% (deleted)}"
      # kontejner podle cgroup (vlastní mount namespace mají i služby s PrivateTmp / ProtectSystem – to nestačí)
      # (docker.service / containerd.service samy jsou na hostiteli; kontejner = docker-<id>.scope, /docker/<id>…)
      if grep -qE 'docker[-/][0-9a-f]{12}|libpod-[0-9a-f]{12}|/lxc[./]|lxc\.payload|kubepods|machine\.slice' \
           "$SVC_PROC/$pid/cgroup" 2>/dev/null; then ctr=1; fi
    fi
    printf 'L\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$proto" "$(svc_scope "$addr")" "$port" "$pid" "$name" "$exe" "$ctr"
  done
}

# #611 B: nastavení sshd jen ze souborů (žádné sshd -T): sshd_config + Include (glob seřazený jako u sshd), první výskyt
# vyhrává. Bloky Match se neposuzují: volba mimo Match = globální, volba jen v Match = "match_only", chybí = "default".
SVC_ETC="${PCVE_ETC:-/etc}"
sshd_walk() {  # sshd_walk <soubor> <v Match 0/1> <hloubka> -> "klíč<TAB>hodnota<TAB>vMatch"
  local file=$1 inm=$2 depth=$3 line key val inc g
  [ "$depth" -le 4 ] && [ "${SSHD_FILES:-0}" -lt 20 ] || return 0
  SSHD_FILES=$((${SSHD_FILES:-0} + 1))
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"; line="${line/=/ }"
    read -r key val _ <<<"$line" || true
    [ -n "$key" ] || continue
    case "${key,,}" in
      match) inm=1 ;;
      include)
        for inc in $val; do
          case "$inc" in /*) ;; *) inc="$SVC_ETC/ssh/$inc" ;; esac
          [[ "$inc" == "$SVC_ETC"/ssh/* ]] || continue  # jen konfigurace sshd, nic jiného se nečte
          for g in $inc; do [ -f "$g" ] && sshd_walk "$g" "$inm" $((depth + 1)); done
        done ;;
      permitrootlogin|passwordauthentication|permitemptypasswords)
        printf '%s\t%s\t%s\n' "${key,,}" "$(printf '%s' "${val,,}" | tr -cd 'a-z-' | cut -c1-24)" "$inm" ;;
    esac
  done < <(head -n 200 "$file" 2>/dev/null)
}

sshd_settings() {  # -> JSON objekt, nebo null (sshd_config chybí / nečitelný)
  [ -r "$SVC_ETC/ssh/sshd_config" ] || { printf 'null'; return; }
  SSHD_FILES=0 sshd_walk "$SVC_ETC/ssh/sshd_config" 0 0 | awk -F '\t' '
    { if ($3 == "0") { if (!($1 in g)) g[$1] = $2 } else m[$1] = 1 }
    END {
      n = split("permitrootlogin:permit_root_login passwordauthentication:password_authentication permitemptypasswords:permit_empty_passwords", k, " ")
      printf "{"
      for (i = 1; i <= n; i++) { split(k[i], kv, ":"); v = (kv[1] in g) ? g[kv[1]] : ((kv[1] in m) ? "match_only" : "default")
        printf "%s\"%s\":\"%s\"", (i > 1 ? "," : ""), kv[2], v }
      printf "}" }'
}

# --------------------------------------------------------------------------- hardware a firmware (#678, 1.20.0)
# Jen /sys/class/dmi/id (čitelné bez dmidecode): výrobce a model stroje, BIOS (výrobce, verze, datum), deska. Sériová
# čísla a UUID se NEČTOU. Hodnoty nejvýš 64 znaků, jen bezpečné znaky. Vypnutí: configure --no-hardware.
HW_DMI="${PCVE_DMI:-/sys/class/dmi/id}"   # PCVE_DMI jen testy

hw_field() {  # $1 = soubor v DMI -> hodnota bez řídicích znaků (prázdné, když chybí / jen zástupný text výrobce)
  local v
  v="$(head -c 256 "$HW_DMI/$1" 2>/dev/null | head -n 1 | tr -cd 'A-Za-z0-9 ._,:/()+-' | cut -c1-64 | sed 's/^ *//; s/ *$//')"
  case "$v" in "To be filled by O.E.M."|"To Be Filled By O.E.M."|"Default string"|"Not Specified"|"System Product Name"|"None") v="" ;; esac
  printf '%s' "$v"
}

# --------------------------------------------------------------------------- stroj: CPU, zdroje balíčků (#678 bod 6, 1.24.0)
# Jen čtení: /sys/devices/system/cpu/vulnerabilities/* (stav ochran), z /proc/cpuinfo výrobce, model a revize mikrokódu
# (první CPU), zdroje balíčků z /etc/apt/sources.list{,.d/*.list,.d/*.sources} a /etc/yum.repos.d/*.repo – z URL jen
# hostname (bez uživatele, hesla, cesty a query), suite, trusted / gpgcheck / enabled. Moduly DKMS jako balíčky
# (source=dkms). Nic se nespouští. Vypnutí: configure --no-host-checks.
HOST_SYS="${PCVE_SYS:-/sys}"   # PCVE_SYS jen testy

host_url_host() {  # URL -> jen hostname (bez schématu, uživatele, hesla, portu, cesty)
  printf '%s' "$1" | sed -e 's#^[A-Za-z0-9+.-]*://##' -e 's#/.*$##' -e 's#^.*@##' -e 's#:[0-9]*$##' |
    tr 'A-Z' 'a-z' | grep -E '^[a-z0-9][a-z0-9.-]{0,252}$' || true
}

host_repos() {  # řádky: typ<TAB>host<TAB>suite<TAB>trusted(0/1)<TAB>enabled(0/1)
  local r f
  r="$(lang_root)"
  for f in "$r"/etc/apt/sources.list "$r"/etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    head -c 262144 "$f" | sed 's/#.*$//' | awk '$1 == "deb" {
        opts = ""; i = 2
        if ($2 ~ /^\[/) { while (i <= NF && opts !~ /\]$/) { opts = opts " " $i; i++ } }
        uri = $i; suite = $(i + 1); tr = (opts ~ /trusted=yes/) ? 1 : 0
        print uri "\t" suite "\t" tr }' | while IFS=$'\t' read -r uri suite tr; do
      printf 'apt\t%s\t%s\t%s\t1\n' "$(host_url_host "$uri")" "$suite" "$tr"
    done
  done
  for f in "$r"/etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    head -c 262144 "$f" | awk 'BEGIN { RS = ""; FS = "\n" } {
        uris = ""; suites = ""; tr = 0; en = 1
        for (i = 1; i <= NF; i++) {
          line = $i; sub(/#.*$/, "", line)
          if (line ~ /^[Uu][Rr][Ii][Ss]:/) { sub(/^[^:]*:[ \t]*/, "", line); uris = line }
          else if (line ~ /^[Ss]uites:/) { sub(/^[^:]*:[ \t]*/, "", line); suites = line }
          else if (line ~ /^[Tt]rusted:[ \t]*yes/) tr = 1
          else if (line ~ /^[Ee]nabled:[ \t]*no/) en = 0
        }
        n = split(uris, u, /[ \t]+/); split(suites, s, /[ \t]+/)
        for (j = 1; j <= n; j++) if (u[j] != "") print u[j] "\t" s[1] "\t" tr "\t" en }' |
      while IFS=$'\t' read -r uri suite tr en; do
        printf 'apt\t%s\t%s\t%s\t%s\n' "$(host_url_host "$uri")" "$suite" "$tr" "$en"
      done
  done
  for f in "$r"/etc/yum.repos.d/*.repo; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    head -c 262144 "$f" | awk -F '=' '
      function flush() { if (sec != "" && url != "") print url "\t" sec "\t" (gpg == "0" ? 1 : 0) "\t" (en == "0" ? 0 : 1) }
      /^[ \t]*\[/ { flush(); sec = $0; gsub(/[][ \t]/, "", sec); url = ""; gpg = ""; en = ""; next }
      /^[ \t]*(baseurl|mirrorlist|metalink)[ \t]*=/ { if (url == "") { v = $0; sub(/^[^=]*=[ \t]*/, "", v); split(v, a, /[ \t]+/); url = a[1] } }
      /^[ \t]*gpgcheck[ \t]*=/ { v = $2; gsub(/[ \t]/, "", v); gpg = v }
      /^[ \t]*enabled[ \t]*=/ { v = $2; gsub(/[ \t]/, "", v); en = v }
      END { flush() }' | while IFS=$'\t' read -r uri sec untrusted en; do
      printf 'yum\t%s\t%s\t%s\t%s\n' "$(host_url_host "$uri")" "$sec" "$untrusted" "$en"
    done
  done
}

host_json() {  # sekce "host" (null = vypnuto)
  local conf_v="" f name val first cpu vendor model mc
  [ -r "$CONF" ] && conf_v="$(conf HOSTCHECKS 2>/dev/null || true)"
  if [ "$conf_v" = 0 ]; then printf 'null'; return; fi
  cpu="${SVC_PROC:-/proc}/cpuinfo"
  vendor="$(head -c 65536 "$cpu" 2>/dev/null | sed -n 's/^vendor_id[[:space:]]*:[[:space:]]*//p' | head -n1 | tr -cd 'A-Za-z0-9 ._-' | cut -c1-40 || true)"
  model="$(head -c 65536 "$cpu" 2>/dev/null | sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' | head -n1 | tr -cd 'A-Za-z0-9 ._@()/+-' | cut -c1-80 || true)"
  mc="$(head -c 65536 "$cpu" 2>/dev/null | sed -n 's/^microcode[[:space:]]*:[[:space:]]*//p' | head -n1 | grep -E '^0x[0-9a-fA-F]{1,16}$' || true)"
  printf '{"cpu":{"vendor":%s,"model":%s,"microcode":%s,"vulnerabilities":{' "$(jstr "$vendor")" "$(jstr "$model")" "$(jstr "$mc")"
  first=1
  for f in "$HOST_SYS"/devices/system/cpu/vulnerabilities/*; do
    [ -f "$f" ] || continue
    name="${f##*/}"
    printf '%s' "$name" | grep -Eq '^[a-z0-9_]{1,40}$' || continue
    val="$(head -c 512 "$f" 2>/dev/null | head -n1 | tr -cd 'A-Za-z0-9 ._,:;()/+=-' | cut -c1-120 || true)"
    [ -n "$first" ] || printf ','; first=""
    printf '%s:%s' "$(jstr "$name")" "$(jstr "$val")"
  done
  printf '}},"repos":['
  first=1
  while IFS=$'\t' read -r typ h suite tr en; do
    [ -n "$h" ] || continue
    printf '%s' "$suite" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._/-]{0,80}$' || suite=""
    [ -n "$first" ] || printf ','; first=""
    printf '{"type":%s,"host":%s,"suite":%s,"unsigned":%s,"enabled":%s}' "$(jstr "$typ")" "$(jstr "$h")" \
      "$(jstr "$suite")" "$([ "$tr" = 1 ] && echo true || echo false)" "$([ "$en" = 0 ] && echo false || echo true)"
  done < <(timeout 10 bash -c "$(declare -f lang_root host_url_host host_repos); host_repos" 2>/dev/null | sort -u | head -n 100)
  printf ']}'
}

# --------------------------------------------------------------------------- NAS: Synology DSM a QNAP (#678 bod 9, 1.27.0)
# Jen čtení: Synology /etc.defaults/VERSION (verze DSM v zápisu NVD 7.2.1-69057-5 jako balíček „dsm“) a balíčky
# z /var/packages/*/INFO (package, version); QNAP /etc/config/uLinux.conf ([System] Version, Number, Build Number ->
# „5.1.4.2596 build 20231128“ jako balíček „qts“, QuTS hero se vynechá) a QPKG z /etc/config/qpkg.conf (název, Version).
# Jen názvy a verze. Vypíná se s --no-apps.
lang_nas() {  # řádky: jméno<TAB><TAB>verze<TAB>synology|qnap
  local r f pv build fix n v
  r="$(lang_root)"
  if [ -r "$r/etc.defaults/VERSION" ] && [ ! -L "$r/etc.defaults/VERSION" ]; then
    pv="$(head -c 4096 "$r/etc.defaults/VERSION" | sed -n 's/^productversion="\([0-9.]*\)"$/\1/p' | head -n1)"
    build="$(head -c 4096 "$r/etc.defaults/VERSION" | sed -n 's/^buildnumber="\([0-9]*\)"$/\1/p' | head -n1)"
    fix="$(head -c 4096 "$r/etc.defaults/VERSION" | sed -n 's/^smallfixnumber="\([0-9]*\)"$/\1/p' | head -n1)"
    if printf '%s' "$pv" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)?$' && [ -n "$build" ]; then
      case "$pv" in *.*.*) ;; *) pv="$pv.0" ;; esac
      v="$pv-$build"; [ -n "$fix" ] && [ "$fix" != 0 ] && v="$v-$fix"
      printf 'dsm\t\t%s\tsynology\n' "$v"
    fi
    for f in "$r"/var/packages/*/INFO; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      n="$(head -c 65536 "$f" | sed -n 's/^package="\([^"]*\)"$/\1/p' | head -n1)"
      v="$(head -c 65536 "$f" | sed -n 's/^version="\([^"]*\)"$/\1/p' | head -n1)"
      printf '%s' "$n" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$' || continue
      printf '%s' "$v" | grep -Eq '^[0-9][0-9A-Za-z._+~-]{0,40}$' || continue
      printf '%s\t\t%s\tsynology\n' "$n" "$v"
    done
  fi
  if [ -r "$r/etc/config/uLinux.conf" ] && [ ! -L "$r/etc/config/uLinux.conf" ]; then
    head -c 262144 "$r/etc/config/uLinux.conf" | awk -F '=' '
      /^\[/ { sec = $0; next }
      sec == "[System]" { k = $1; gsub(/^[ \t]+|[ \t]+$/, "", k); val = $2; gsub(/^[ \t]+|[ \t]+$/, "", val)
        if (k == "Version") ver = val; else if (k == "Number") num = val; else if (k == "Build Number") b = val
        else if (k == "Model" && tolower(val) ~ /hero/) hero = 1 }
      END { if (!hero && ver ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ && num ~ /^[0-9]{4}$/ && b ~ /^[0-9]{8}$/)
              printf "qts\t\t%s.%s build %s\tqnap\n", ver, num, b }'
    if [ -r "$r/etc/config/qpkg.conf" ] && [ ! -L "$r/etc/config/qpkg.conf" ]; then
      head -c 1048576 "$r/etc/config/qpkg.conf" | awk -F '=' '
        function flush() { if (n ~ /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/ && v ~ /^[0-9][0-9A-Za-z._+~-]{0,40}$/) print n "\t\t" v "\tqnap" }
        /^\[/ { flush(); n = $0; gsub(/[][ \t]/, "", n); v = ""; next }
        { k = $1; gsub(/^[ \t]+|[ \t]+$/, "", k); if (k == "Version") { v = $2; gsub(/^[ \t]+|[ \t]+$/, "", v) } }
        END { flush() }'
    fi
  fi
}

lang_dkms() {  # /var/lib/dkms/<modul>/<verze>/ -> modul<TAB><TAB>verze<TAB>dkms
  local r d m v
  r="$(lang_root)"
  for d in "$r"/var/lib/dkms/*/*/; do
    [ -d "$d" ] || continue
    d="${d%/}"; v="${d##*/}"; m="${d%/*}"; m="${m##*/}"
    printf '%s' "$m" | grep -Eq '^[a-z0-9][a-z0-9_.-]{0,60}$' || continue
    printf '%s' "$v" | grep -Eq '^[0-9][0-9A-Za-z._+~-]{0,60}$' || continue
    printf '%s\t\t%s\tdkms\n' "$m" "$v"
  done | sort -u | head -n 50
}

# --------------------------------------------------------------------------- moduly webserveru a PHP (#678 bod 5b, 1.25.0)
# Jen čtení konfigurace, nic se nespouští (ani apache2ctl -M, nginx -V, php -m): které moduly Apache / nginx a rozšíření
# PHP jsou zapnuté. Moduly z balíčků distribuce už v inventáři jsou (balíček); tady jen jméno a příznak „mimo /usr/lib*“
# (ručně zkompilovaný modul). Rozšíření z PECL (registr pear) s verzí jako balíčky source=pecl. Vypíná se s --no-apps.
WEBMODS_MAX=200

web_modules() {  # řádky: apache|nginx<TAB>jméno<TAB>local(0/1) nebo php<TAB>rozšíření<TAB>verze PHP<TAB>SAPI
  local r f d v sapi
  r="$(lang_root)"
  for f in "$r"/etc/apache2/mods-enabled/*.load "$r"/etc/httpd/conf.modules.d/*.conf "$r"/etc/httpd/conf/httpd.conf; do
    [ -f "$f" ] || continue
    head -c 262144 "$f" | sed 's/#.*$//' | awk '$1 == "LoadModule" && NF >= 3 {
      loc = ($3 ~ /^\// && $3 !~ /^\/usr\/(lib|lib64|libexec|share)\//) ? 1 : 0; print "apache\t" $2 "\t" loc }'
  done
  for f in "$r"/etc/nginx/modules-enabled/*.conf "$r"/etc/nginx/nginx.conf; do
    [ -f "$f" ] || continue
    head -c 262144 "$f" | sed 's/#.*$//' | awk '$1 == "load_module" {
      p = $2; gsub(/[";]/, "", p); loc = (p ~ /^\// && p !~ /^\/usr\/(lib|lib64|libexec|share)\//) ? 1 : 0
      n = split(p, a, "/"); m = a[n]; sub(/\.so$/, "", m); print "nginx\t" m "\t" loc }'
  done
  for f in "$r"/etc/php/*/*/conf.d/*.ini "$r"/etc/php.d/*.ini "$r"/etc/opt/remi/php*/php.d/*.ini; do
    [ -f "$f" ] || continue
    d="${f%/conf.d/*}"; v=""; sapi=""
    case "$f" in
      "$r"/etc/php/*/*/conf.d/*) sapi="${d##*/}"; v="${d%/*}"; v="${v##*/}" ;;
      "$r"/etc/opt/remi/php*) v="${f#"$r"/etc/opt/remi/php}"; v="${v%%/*}"; v="${v:0:1}.${v:1}" ;;
    esac
    head -c 65536 "$f" | sed 's/;.*$//' | sed -n -E 's/^[[:space:]]*(zend_)?extension[[:space:]]*=[[:space:]]*"?([^"[:space:]]+)"?.*$/\2/p' |
      while IFS= read -r e; do
        e="${e##*/}"; e="${e%.so}"
        printf 'php\t%s\t%s\t%s\n' "$e" "$v" "$sapi"
      done
  done
}

webmods_json() {  # sekce "webmods" (null = vypnuto --no-apps)
  local conf_v="" kind name a b first_a=1 first_n=1 first_p=1
  [ -r "$CONF" ] && conf_v="$(conf APPS 2>/dev/null || true)"
  if [ "$conf_v" = 0 ]; then printf 'null'; return; fi
  local lines
  lines="$(timeout 10 bash -c "$(declare -f lang_root web_modules); web_modules" 2>/dev/null | sort -u | head -n $((WEBMODS_MAX * 3)) || true)"
  printf '{"apache":['
  while IFS=$'\t' read -r kind name a b; do
    [ "$kind" = apache ] || continue
    printf '%s' "$name" | grep -Eq '^[A-Za-z0-9_.-]{1,64}$' || continue
    [ -n "$first_a" ] || printf ','; first_a=""
    printf '{"name":%s,"local":%s}' "$(jstr "$name")" "$([ "$a" = 1 ] && echo true || echo false)"
  done <<<"$lines"
  printf '],"nginx":['
  while IFS=$'\t' read -r kind name a b; do
    [ "$kind" = nginx ] || continue
    printf '%s' "$name" | grep -Eq '^[A-Za-z0-9_.-]{1,64}$' || continue
    [ -n "$first_n" ] || printf ','; first_n=""
    printf '{"name":%s,"local":%s}' "$(jstr "$name")" "$([ "$a" = 1 ] && echo true || echo false)"
  done <<<"$lines"
  printf '],"php":['
  while IFS=$'\t' read -r kind name a b; do
    [ "$kind" = php ] || continue
    printf '%s' "$name" | grep -Eq '^[A-Za-z0-9_.-]{1,64}$' || continue
    printf '%s' "$a" | grep -Eq '^([0-9]\.[0-9]{1,2})?$' || a=""
    printf '%s' "$b" | grep -Eq '^[a-z0-9_-]{0,20}$' || b=""
    [ -n "$first_p" ] || printf ','; first_p=""
    printf '{"ext":%s,"php":%s,"sapi":%s}' "$(jstr "$name")" "$(jstr "$a")" "$(jstr "$b")"
  done <<<"$lines"
  printf ']}'
}

lang_pecl() {  # registr PECL (pear) -> rozšíření<TAB><TAB>verze<TAB>pecl
  local r f n v
  r="$(lang_root)"
  for f in "$r"/usr/share/php/.registry/.channel.pecl.php.net/*.reg "$r"/usr/share/pear/.registry/.channel.pecl.php.net/*.reg; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    n="${f##*/}"; n="${n%.reg}"
    printf '%s' "$n" | grep -Eq '^[a-z0-9][a-z0-9_.-]{0,60}$' || continue
    v="$(head -c 262144 "$f" | grep -o 's:7:"version";a:[0-9]*:{s:7:"release";s:[0-9]*:"[^"]*"' | head -n1 | sed 's/.*"\([^"]*\)"$/\1/' || true)"
    printf '%s' "$v" | grep -Eq '^[0-9][0-9A-Za-z._+~-]{0,40}$' || continue
    printf '%s\t\t%s\tpecl\n' "$n" "$v"
  done | sort -u | head -n 100
}

# --------------------------------------------------------------------------- hosté na hypervizoru (#678 bod 7, 1.26.0)
# Jen čtení konfigurace, nic se nespouští (ani qm / pct / virsh): Proxmox VE /etc/pve/qemu-server/*.conf (VM)
# a /etc/pve/lxc/*.conf (kontejnery) – jen name / hostname, ostype (+ arch u LXC), onboot, template; libvirt
# /etc/libvirt/qemu/*.xml – jen <name> a libosinfo os id. Běží = existuje .pid (qemu-server / libvirt) nebo cgroup
# kontejneru. Neposílá se popis (description bývá s poznámkami / hesly), disky, MAC, IP, cloud-init, args, hookscript.
# Nejvýš GUESTS_MAX hostů, soubor do 64 KiB. Vypnutí: configure --no-hypervisor.
GUESTS_MAX=2000

guest_line() {  # platforma kind id name os onboot template running -> JSON objekt (prázdné jméno = nic)
  local name="$4" os="$5"
  printf '%s' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' || return 0
  printf '%s' "$os" | grep -Eq '^[A-Za-z0-9._:/-]{0,80}$' || os=""
  printf '{"platform":%s,"kind":%s,"id":%s,"name":%s,"os":%s,"onboot":%s,"template":%s,"running":%s}\n' \
    "$(jstr "$1")" "$(jstr "$2")" "$(jstr "$3")" "$(jstr "$name")" "$(jstr "$os")" "$6" "$7" "$8"
}

guests_list() {  # JSON objekty po řádcích
  local r f id name os onboot tmpl run kind
  r="$(lang_root)"
  for kind in vm lxc; do
    for f in "$r"/etc/pve/"$( [ "$kind" = vm ] && echo qemu-server || echo lxc )"/*.conf; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      id="${f##*/}"; id="${id%.conf}"
      printf '%s' "$id" | grep -Eq '^[0-9]{1,9}$' || continue
      # jen hlavní sekce (snímky [název] dál ne)
      eval "$(head -c 65536 "$f" | awk -F': ' '/^\[/ { exit } { print }' | awk -F': ' '
        $1 == "name" || $1 == "hostname" { n = $2 } $1 == "ostype" { o = $2 } $1 == "arch" { a = $2 }
        $1 == "onboot" { b = $2 } $1 == "template" { t = $2 }
        END { gsub(/[^A-Za-z0-9._-]/, "", n); gsub(/[^A-Za-z0-9._-]/, "", o); gsub(/[^A-Za-z0-9._-]/, "", a)
              printf "name=%s os=%s%s onboot=%s tmpl=%s\n", n, o, (a != "" ? "/" a : ""), (b == "1" ? "true" : "false"),
                     (t == "1" ? "true" : "false") }')"
      run=false
      if [ "$kind" = vm ]; then [ -f "$r/var/run/qemu-server/$id.pid" ] && run=true
      else [ -d "$HOST_SYS/fs/cgroup/lxc/$id" ] && run=true; fi
      guest_line proxmox "$( [ "$kind" = vm ] && echo vm || echo container )" "$id" "$name" "$os" "$onboot" "$tmpl" "$run"
    done
  done
  for f in "$r"/etc/libvirt/qemu/*.xml; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    name="$(head -c 65536 "$f" | sed -n 's:^[[:space:]]*<name>\([^<]*\)</name>.*:\1:p' | head -n 1)"
    os="$(head -c 65536 "$f" | grep -o '<libosinfo:os id="[^"]*"' | head -n 1 | sed 's/.*id="\([^"]*\)"/\1/' || true)"
    os="${os#http://}"; os="${os#https://}"
    run=false; [ -n "$name" ] && [ -f "$r/var/run/libvirt/qemu/$name.pid" ] && run=true
    guest_line libvirt vm "" "$name" "$os" false false "$run"
  done
}

guests_json() {  # sekce "guests" (null = vypnuto)
  local conf_v="" first=1 line
  [ -r "$CONF" ] && conf_v="$(conf HYPERVISOR 2>/dev/null || true)"
  if [ "$conf_v" = 0 ]; then printf 'null'; return; fi
  printf '['
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ -n "$first" ] || printf ','; first=""
    printf '%s' "$line"
  done < <(timeout 10 bash -c "HOST_SYS=$(printf '%q' "$HOST_SYS"); $(declare -f lang_root jstr guest_line guests_list); guests_list" 2>/dev/null | head -n "$GUESTS_MAX")
  printf ']'
}

hardware_json() {  # sekce "hardware" (null = vypnuto / bez DMI)
  local conf_v="" vendor model virt
  [ -r "$CONF" ] && conf_v="$(conf HARDWARE 2>/dev/null || true)"
  if [ "$conf_v" = 0 ] || [ ! -d "$HW_DMI" ]; then printf 'null'; return; fi
  vendor="$(hw_field sys_vendor)"; model="$(hw_field product_name)"
  case "$vendor $model" in
    *QEMU*|*KVM*|*VMware*|*"Microsoft Corporation Virtual Machine"*|*Xen*|*innotek*|*VirtualBox*|*"Amazon EC2"*|*Google*|*Parallels*|*OpenStack*|*DigitalOcean*|*Hetzner*vServer*) virt=true ;;
    *) virt=false ;;
  esac
  printf '{"vendor":%s,"model":%s,"version":%s,"virtual":%s,"bios":{"vendor":%s,"version":%s,"date":%s,"release":%s},"board":{"vendor":%s,"name":%s}}' \
    "$(jstr "$vendor")" "$(jstr "$model")" "$(jstr "$(hw_field product_version)")" "$virt" \
    "$(jstr "$(hw_field bios_vendor)")" "$(jstr "$(hw_field bios_version)")" "$(jstr "$(hw_field bios_date)")" \
    "$(jstr "$(hw_field bios_release)")" "$(jstr "$(hw_field board_vendor)")" "$(jstr "$(hw_field board_name)")"
}

services_json() {  # sekce "services" hlášení (null = vypnuto / nezjištěno)
  local v="" first f
  [ -r "$CONF" ] && v="$(conf SERVICES 2>/dev/null || true)"
  if [ "$v" = 0 ]; then printf 'null'; return; fi
  SVC_TMP="$(mktemp -d)"
  timeout 20 bash -c "$(declare -f svc_scope svc_collect); SVC_MAX=$SVC_MAX SVC_PROC='$SVC_PROC' SVC_TMP='$SVC_TMP'; svc_collect" \
    >"$SVC_TMP/all" 2>/dev/null || true
  if [ ! -s "$SVC_TMP/all" ]; then printf 'null'; rm -f "$SVC_TMP"/*; rmdir "$SVC_TMP"; return; fi
  # balíčky binárek (procesy v kontejnerech a domovské adresáře ne)
  awk -F '\t' '($1 == "U" && $6 ~ /^\//) { print $6 } ($1 == "L" && $8 == "0" && $7 ~ /^\//) { print $7 }' "$SVC_TMP/all" |
    grep -vE '^/(home|root)/' | sort -u | head -n 200 >"$SVC_TMP/bins" || true
  timeout 20 bash -c "$(declare -f svc_pkg_of); svc_pkg_of" <"$SVC_TMP/bins" >"$SVC_TMP/pkgs" 2>/dev/null || true
  awk -F '\t' -v OFS='\t' 'NR == FNR { pk[$1] = $2; next }
    function priv(p) { return (p ~ /^\/(home|root)\//) ? "" : p }
    $1 == "U" { if ($7 ~ /^[1-9][0-9]*$/) unitpid[$7] = $2; print "U", $2, $3, $4, $5, pk[$6], priv($6); next }
    $1 == "L" { print "L", $2, $3, $4, $6, ($8 == "1" ? "" : pk[$7]), unitpid[$5], $8, ($8 == "1" ? "" : priv($7)) }' \
    "$SVC_TMP/pkgs" "$SVC_TMP/all" >"$SVC_TMP/rows"
  printf '{"collected":"%s","units":[' "$(grep -q '^U' "$SVC_TMP/all" && echo systemd || echo none)"
  first=1
  while IFS=$'\037' read -r -a f; do
    [ "${f[0]}" = U ] || continue
    [ -n "$first" ] || printf ','; first=""
    printf '{"name":%s,"active":%s,"sub":%s,"enabled":%s,"package":%s,"binary":%s}' "$(jstr "${f[1]}")" \
      "$(jstr "${f[2]}")" "$(jstr "${f[3]}")" "$(jstr "${f[4]}")" "$(jstr "${f[5]:-}")" "$(jstr "${f[6]:-}")"
  done < <(tr '\t' '\037' <"$SVC_TMP/rows")
  printf '],"listeners":['
  first=1
  while IFS=$'\037' read -r -a f; do
    [ "${f[0]}" = L ] || continue
    [ -n "$first" ] || printf ','; first=""
    printf '{"proto":%s,"scope":%s,"port":%d,"process":%s,"package":%s,"unit":%s,"container":%s,"binary":%s}' \
      "$(jstr "${f[1]}")" "$(jstr "${f[2]}")" "${f[3]}" "$(jstr "${f[4]:-}")" "$(jstr "${f[5]:-}")" \
      "$(jstr "${f[6]:-}")" "$([ "${f[7]:-0}" = 1 ] && echo true || echo false)" "$(jstr "${f[8]:-}")"
  done < <(tr '\t' '\037' <"$SVC_TMP/rows")
  printf '],"settings":{"sshd":%s}}' "$(timeout 5 bash -c "$(declare -f sshd_walk sshd_settings); SVC_ETC='$SVC_ETC'; sshd_settings" 2>/dev/null || printf 'null')"
  rm -f "$SVC_TMP"/*; rmdir "$SVC_TMP"
}

payload() {
  local host machine_id ip kernel fmt pkgs_file
  host="$(host_name)"
  machine_id="$(machine_id)"
  ip="${PCVE_TEST_IP-$(ip -o route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") print $(i+1) }' | head -n1 || true)}"
  kernel="${PCVE_TEST_KERNEL:-$(uname -r)}"
  pkgs_file="$(mktemp)"
  fmt="$(collect_packages 2>&1 >"$pkgs_file" | tail -n1)"
  # testy (PCVE_TEST_PKGS) čtou balíčky mimo distribuci jen z vlastního kořene PCVE_TEST_ROOT, ne ze stroje
  if [ -z "${PCVE_TEST_PKGS:-}" ] || [ -n "${PCVE_TEST_ROOT:-}" ]; then timeout 60 bash -c "$(declare -f lang_root lang_pip lang_npm lang_gem lang_composer lang_snap lang_flatpak collect_lang_packages); LANG_MAX=$LANG_MAX; collect_lang_packages" >>"$pkgs_file" 2>/dev/null || true
    if [ "$( { [ -r "$CONF" ] && conf JAVA; } 2>/dev/null || true)" != 0 ]; then  # #678: Java knihovny (vypnutí --no-java)
      timeout 60 nice -n 10 bash -c "$(declare -f lang_root lang_maven); LANG_MAX=$LANG_MAX; lang_maven" >>"$pkgs_file" 2>/dev/null || true
    fi
    if [ "$( { [ -r "$CONF" ] && conf APPS; } 2>/dev/null || true)" != 0 ]; then  # #678 bod 2: aplikace (vypnutí --no-apps)
      timeout 30 nice -n 10 bash -c "$(declare -f lang_root webapp_ver webapp_one lang_webapps); APPS_MAX=$APPS_MAX; WP_PLUGINS_MAX=$WP_PLUGINS_MAX; lang_webapps" >>"$pkgs_file" 2>/dev/null || true
      timeout 10 bash -c "$(declare -f lang_root lang_nas); lang_nas" >>"$pkgs_file" 2>/dev/null || true  # #678 bod 9: DSM / QNAP
      timeout 10 bash -c "$(declare -f lang_root lang_pecl); lang_pecl" >>"$pkgs_file" 2>/dev/null || true  # #678 bod 5b
    fi
    if [ "$( { [ -r "$CONF" ] && conf BINARIES; } 2>/dev/null || true)" != 0 ]; then  # #678 bod 3: Go / Rust / .NET / conda
      timeout 60 nice -n 10 bash -c "$(declare -f lang_root lang_binaries); LANG_MAX=$LANG_MAX; lang_binaries" >>"$pkgs_file" 2>/dev/null || true
      timeout 10 nice -n 10 bash -c "$(declare -f lang_root lang_runtimes); lang_runtimes" 2>/dev/null | sort -u >>"$pkgs_file" || true  # #678 bod 4
      timeout 10 nice -n 10 bash -c "$(declare -f lang_root lang_databases); lang_databases" 2>/dev/null | sort -u >>"$pkgs_file" || true  # #678 bod 5
    fi
    if [ "$( { [ -r "$CONF" ] && conf HOSTCHECKS; } 2>/dev/null || true)" != 0 ]; then  # #678 bod 6: moduly DKMS
      timeout 10 bash -c "$(declare -f lang_root lang_dkms); lang_dkms" >>"$pkgs_file" 2>/dev/null || true
    fi
  fi
  printf '{"agent":{"version":%s,"platform":"linux","interval":%s,"containers":%s,"auto_update":{"mode":%s,"delay":%d,"last":%s}},' \
    "$(jstr "$AGENT_VERSION")" "$(jstr "$(current_interval)")" "$(jstr "$(current_containers)")" \
    "$(jstr "$(au_mode)")" "$(au_delay)" "$(jstr "$(au_state)")"
  printf '"hostname":%s,"machine_id":%s,"ip":%s,' "$(jstr "$host")" "$(jstr "$machine_id")" "$(jstr "$ip")"
  printf '"os":{"family":"linux","id":%s,"version_id":%s,"name":%s,"kernel":%s,' \
    "$(jstr "$(os_release_value ID)")" "$(jstr "$(os_release_value VERSION_ID)")" \
    "$(jstr "$(os_release_value PRETTY_NAME)")" "$(jstr "$kernel")"
  # 1.9.0 (#579): odvozené distribuce (Mint, Pop!_OS, LMDE, Devuan…) – server z nich určí základ (Ubuntu / Debian)
  printf '"id_like":%s,"version_codename":%s,"ubuntu_codename":%s,"debian_codename":%s},' \
    "$(jstr "$(os_release_value ID_LIKE)")" "$(jstr "$(os_release_value VERSION_CODENAME)")" \
    "$(jstr "$(os_release_value UBUNTU_CODENAME)")" "$(jstr "$(os_release_value DEBIAN_CODENAME)")"
  # 1.1.0: běžící kernel, restart, služby k restartu, poslední start
  local ids kpkg reboot rdir="${PCVE_TEST_RUN_DIR:-/var/run}"
  ids="$(os_release_value ID) $(os_release_value ID_LIKE)"
  kpkg="$(kernel_package "$ids" "$kernel" "${PCVE_TEST_UNAME_V:-$(uname -v 2>/dev/null || true)}" \
          "$(cat "${PCVE_TEST_VERSION_SIGNATURE:-/proc/version_signature}" 2>/dev/null || true)")"
  reboot="$(reboot_state)"
  printf '"running_kernel":{"release":%s,"version":%s,"package":%s},' "$(jstr "$kernel")" \
    "$(jstr "$(printf '%s' "$kpkg" | cut -f1)")" "$(jstr "$(printf '%s' "$kpkg" | cut -f2)")"
  printf '"reboot_required":%s,"reboot_reason":%s,' "${reboot%%$'\t'*}" "$(jstr "${reboot#*$'\t'}")"
  printf '"reboot_packages":'
  { cat "$rdir/reboot-required.pkgs" 2>/dev/null || true; } | json_list 50 '^[A-Za-z0-9][A-Za-z0-9+.~:_-]*$'
  printf ',"services_restart":'
  services_restart | json_list 100 '^[A-Za-z0-9][A-Za-z0-9@._:\\-]*$'
  printf ',"last_boot":%s,' "$(jstr "$(last_boot)")"
  printf '"livepatch":{"active":'
  livepatch_active | json_list 20 '^[A-Za-z0-9][A-Za-z0-9_.-]*$'
  printf ',"status":%s},' "$(jstr "$(livepatch_status)")"
  printf '"hardware":'
  hardware_json
  printf ',"host":'
  host_json
  printf ',"webmods":'
  webmods_json
  printf ',"guests":'
  guests_json
  printf ',"services":'
  services_json
  printf ',"packages":'
  if [ -s "$pkgs_file" ]; then packages_json "${fmt:-none}" <"$pkgs_file"; else printf '[]'; fi
  printf '}\n'
  rm -f "$pkgs_file"
}

# --------------------------------------------------------------------------- konfigurace a odeslání

conf() {  # hodnota z konfigurace; soubor se jen čte, nikdy nespouští (source)
  [ -r "$CONF" ] || die "missing $CONF (run: install --url … --key …)"
  sed -n "s/^$1=//p" "$CONF" | head -n1
}

# --------------------------------------------------------------------------- offline (1.2.0)

# Offline hlášení: stejné hlášení jako payload, obalené časem, verzí a prefixem klíče (bez tajemství).
# $1 = cílový soubor (.gz = gzip), $2 = prefix klíče. Zápis atomicky přes dočasný soubor ve stejné složce, 0600.
safe_dir() {  # #129: složka patří tomuto účtu (EUID) a skupina ani ostatní do ní nesmí zapisovat
  local st
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  st="$(stat -c '%u %a' -- "$1" 2>/dev/null)" || return 1
  # sticky bit (např. /tmp): cizí účet náš dočasný soubor nesmaže ani nepřejmenuje, odkaz místo něj nepodstrčí
  case "${st#* }" in [1357]???) return 0 ;; esac
  [ "${st%% *}" = "$EUID" ] || return 1
  case "${st#* }" in *[2367]?|*[2367]) return 1 ;; esac
  return 0
}

write_offline() {
  local out="$1" prefix="$2" dir tmp now
  case "$prefix" in ????????) ;; *) die "key prefix must be 8 characters (pcve_<prefix>_…)";; esac
  case "$prefix" in *[!0-9a-f]*) die "key prefix must be 8 hexadecimal characters";; esac
  dir="$(dirname -- "$out")"
  [ -d "$dir" ] || die "directory $dir does not exist"
  # #129: do složky smí zapisovat jen tento účet – jinak by kdokoli s právem zápisu podstrčil místo dočasného
  # souboru symbolický odkaz (přepis / chmod cizího souboru jako root)
  safe_dir "$dir" || die "directory $dir is writable by other users or not owned by this account; write reports to a directory only root can write to (others may read it)"
  [ ! -L "$out" ] || die "$out is a symlink"
  tmp="$(mktemp "$dir/.nightwarden-agent.XXXXXX")"
  trap "rm -f '$tmp'" EXIT
  now="${PCVE_TEST_NOW:-$(date +%s)}"
  {
    printf '{"format":"nightwarden-offline-report","format_version":1,"generated_at":"%s",' \
      "$(date -u -d "@$now" +%Y-%m-%dT%H:%M:%SZ)"
    printf '"key_prefix":"%s","agent_version":%s,"hostname":%s,"machine_id":%s,"report":' \
      "$prefix" "$(jstr "$AGENT_VERSION")" "$(jstr "$(host_name)")" "$(jstr "$(machine_id)")"
    payload | tr -d '\n'
    printf '}\n'
  } | case "$out" in *.gz) gzip -9n ;; *) cat ;; esac >"$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$out"
  trap - EXIT
  echo "nightwarden-agent: offline report written to $out ($(wc -c <"$out") bytes)"
}

key_prefix_of() {  # pcve_<prefix>_<tajemství> -> prefix
  local k="${1#pcve_}"
  printf '%s' "${k%%_*}"
}

run_cmd() {  # run [--output FILE] [--key-prefix P]
  local out="" prefix=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --output|-o) out="${2:-}"; shift 2 ;;
      --key-prefix) prefix="${2:-}"; shift 2 ;;
      *) die "unknown option $1" ;;
    esac
  done
  if [ -z "$out" ] && [ -r "$CONF" ] && [ "$(conf MODE)" = offline ]; then
    out="$(conf DIR)/$(host_name)-$(date -u +%Y%m%d).json"
  fi
  if [ -n "$out" ]; then
    if [ -z "$prefix" ] && [ -r "$CONF" ]; then
      prefix="$(conf KEY_PREFIX)"
      [ -n "$prefix" ] || prefix="$(key_prefix_of "$(conf KEY)")"
    fi
    [ -n "$prefix" ] || die "no key prefix: use --key-prefix (the part after pcve_ in the agent key) or install first"
    write_offline "$out" "$prefix"
  else
    send
  fi
}

send() {
  local url key ca tmp hdr resp code
  url="$(conf URL)"; key="$(conf KEY)"; ca="$(conf CA)"
  case "$url" in https://*) ;; *) die "URL must start with https://";; esac
  [ -n "$key" ] || die "KEY is empty in $CONF"
  tmp="$(mktemp)"; hdr="$(mktemp)"; resp="$(mktemp)"
  # cesty rozbalené hned: trap běží až po návratu z funkce, kdy lokální proměnné už neexistují
  trap "rm -f '$tmp' '$hdr' '$resp'" EXIT
  payload >"$tmp"
  # klíč v souboru, ne na příkazové řádce (byl by vidět v `ps`)
  printf 'Authorization: Bearer %s\nContent-Type: application/json\nUser-Agent: nightwarden-agent/%s\n' \
    "$key" "$AGENT_VERSION" >"$hdr"
  set -- --silent --show-error --proto =https --proto-redir =https --connect-timeout 20 --max-time 120 \
    --header @"$hdr" --data-binary @"$tmp" --output "$resp" --write-out '%{http_code}'
  [ -n "$ca" ] && set -- "$@" --cacert "$ca"
  # znovu jen když se nepodaří spojení; odpověď serveru (i 429 "počkej") se neopakuje, příště to zkusí timer
  local attempt rc
  for attempt in 1 2 3; do
    rc=0
    code="$(curl "$@" "${url%/}/api/v1/agent/report")" || rc=$?
    [ "$rc" = 0 ] && break
    case "$rc" in
      6|7|28|52|55|56) ;;  # DNS, spojení, timeout, přerušené spojení: zkusit znovu
      *) die "cannot send to ${url} (curl error $rc, e.g. 60 = untrusted certificate: use --ca)" ;;
    esac
    [ "$attempt" = 3 ] && die "cannot reach ${url} (curl error $rc)"
    sleep $((attempt * 30))
  done
  case "$code" in
    2??) save_machine_key "$resp"
         # klíč stroje (#348) se nikdy nevypíše (výstup jde do logu cronu / journalu)
         echo "nightwarden-agent: report sent ($(wc -c <"$tmp") bytes): $(sed 's/"machine_key": *"[^"]*"/"machine_key": "(saved)"/' "$resp")"
         # v podshellu: vlastní úklid (trap) a chyba kontejnerů nikdy neshodí hlášení balíčků
         case "$(conf CONTAINERS)" in 1|all) ( containers_send ) || echo "nightwarden-agent: containers: failed ($?)" >&2 ;; esac
         # #623: automatická aktualizace jen se zapnutou volbou, v podshellu (chyba nikdy neshodí hlášení)
         if [ "$(au_mode)" != off ]; then ( auto_update_check "$resp" ) || echo "nightwarden-agent: auto-update: failed ($?)" >&2; fi
         true ;;
    429) echo "nightwarden-agent: server asks to wait: $(cat "$resp")" >&2 ;;
    *) die "server answered HTTP $code: $(cat "$resp")" ;;
  esac
}

# #348 (1.4.0): server po prvním hlášení klíčem klienta vydá stroji VLASTNÍ klíč (jen jednou, v odpovědi). Uloží se do
# konfigurace místo klíče klienta (atomicky, 0600 root) – klíč klienta na stroji nezůstane. Když se uložení nepovede,
# agent skončí chybou a klíč nikam nevypíše; další hlášení klíčem klienta server odmítne (stroj má vlastní klíč) –
# admin ho pak u stroje zruší a agent se znovu nainstaluje. Žádný návrat na klíč klienta (bez tichého fallbacku).
save_machine_key() {  # $1 = soubor s odpovědí serveru
  local mk tmp
  mk="$(sed -n 's/.*"machine_key": *"\(pcve_[0-9a-f]\{8\}_[A-Za-z0-9_-]\{20,64\}\)".*/\1/p' "$1" | head -n 1)"
  [ -n "$mk" ] || return 0
  [ -r "$CONF" ] && [ ! -L "$CONF" ] || die "cannot save the machine key: $CONF missing or a symlink"
  tmp="$(mktemp "$CONF.XXXXXX")" || die "cannot save the machine key (mktemp)"
  chmod 0600 "$tmp"
  { grep -v '^KEY=' "$CONF"; printf 'KEY=%s\n' "$mk"; } >"$tmp" || { rm -f "$tmp"; die "cannot save the machine key"; }
  chown root:root "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$CONF" || { rm -f "$tmp"; die "cannot save the machine key"; }
  echo "nightwarden-agent: this machine got its own key (saved in $CONF, the client key was removed)"
}

# --------------------------------------------------------------------------- kontejnery (1.7.0, #338)
#
# Bezpečnost (agent běží jako root): do příkazů jde jen ID image ověřené regexem ^sha256:[0-9a-f]{64}$; názvy, tagy
# a labely nikdy do shellu ani do argumentů (jen do JSON přes jstr a do URL přes urlenc). Jen čtecí příkazy runtime
# (ps, inspect, image inspect, image save) – žádné exec / run / create / pull. Limity: 50 image na hlášení, 120 s na image,
# image > 4 GB se přeskočí, nice / ionice, dočasné soubory v mktemp -d s úklidem.

CT_MAX_IMAGES=50
CT_TIMEOUT=120
CT_MAX_BYTES=$((2 * 1024 * 1024 * 1024))   # větší image se přeskočí (review #417: dřív 4 GB)
CT_BUDGET="${PCVE_CT_BUDGET:-900}"         # celkový čas na SBOM v jednom běhu (15 min); zbytek příště (server vrátí need)
CT_LOCK="${ROOT}/run/nightwarden-agent-containers.lock"

ct_workdir() {  # pracovní složka mimo /tmp (často tmpfs = RAM): WORKDIR z konfigurace, jinak stav agenta /var/lib/nightwarden-agent
  local d
  d="$(conf WORKDIR 2>/dev/null || true)"
  if [[ -z "$d" || ! -d "$d" ]]; then  # #622: vlastní stav agenta (malé soubory metadat), ne /tmp
    d="${ROOT}/var/lib/nightwarden-agent"
    { mkdir -p "$d" && chmod 0700 "$d"; } 2>/dev/null || d=/var/tmp
  fi
  mktemp -d "$d/nightwarden-ct.XXXXXX"
}

ct_free_kb() { df -Pk "$1" 2>/dev/null | awk 'NR == 2 { print $4 + 0 }'; }

CT_CLEANUP=()  # 1.7.1: vše k úklidu po běhu kontejnerů (pracovní složka, zámek mkdir) – JEDEN trap (review #417)
ct_summary() {  # #622: shrnutí běhu vždy (i když se něco přeskočí nebo běh skončí dřív)
  [ -n "${CT_SUMMARY:-}" ] || return 0
  echo "nightwarden-agent: containers: $CT_SUMMARY, ${CT_SENT:-0} SBOM sent, ${CT_SKIPPED:-0} skipped"
  CT_SUMMARY=""
}
ct_cleanup() { local d; ct_summary || true; for d in "${CT_CLEANUP[@]}"; do rm -rf -- "$d"; done; }

ct_lock() {  # jeden běh kontejnerů najednou (timer + ruční run); podshell drží zámek do konce
  if [[ -z "${PCVE_NO_FLOCK:-}" ]] && command -v flock >/dev/null 2>&1; then  # PCVE_NO_FLOCK jen testy
    # #622: 2>/dev/null jen pro tento příkaz – `exec 8>… 2>/dev/null` přesměroval stderr celého běhu kontejnerů
    # (všechny chybové hlášky, i „server answered HTTP …“, mizely)
    { exec 8>"$CT_LOCK"; } 2>/dev/null || return 0  # bez /run (nezvyklý systém) bez zámku
    flock -n 8 || return 1
    return 0
  fi
  if mkdir "$CT_LOCK.d" 2>/dev/null; then
    CT_CLEANUP+=("$CT_LOCK.d")
    return 0
  fi
  # zámek starší než 2 h = po pádu, převzít
  if [[ -n "$(find "$CT_LOCK.d" -maxdepth 0 -mmin +120 2>/dev/null)" ]]; then
    rm -rf "$CT_LOCK.d"; mkdir "$CT_LOCK.d" 2>/dev/null && { CT_CLEANUP+=("$CT_LOCK.d"); return 0; }
  fi
  return 1
}

ct_runtimes() {  # 1.13.1: Docker i rootový Podman (oba, když běží oba); rootless Podman jiných uživatelů ne
  local found=1
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then echo docker; found=0; fi
  if command -v podman >/dev/null 2>&1 && [ "$(readlink -f "$(command -v podman)")" != "$(readlink -f "$(command -v docker 2>/dev/null || echo /nonexistent)")" ]; then
    echo podman; found=0  # podman-docker: `docker` je jen odkaz na podman – jednou
  fi
  return "$found"
}

ct_id_ok() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]]; }

ct_slow() {  # spustí příkaz s nižší prioritou a časovým limitem (bez shellu: argumenty se předávají beze změny)
  local pre=()
  command -v timeout >/dev/null 2>&1 && pre+=(timeout "$CT_TIMEOUT")
  command -v nice >/dev/null 2>&1 && pre+=(nice -n 19)
  command -v ionice >/dev/null 2>&1 && pre+=(ionice -c 3)
  "${pre[@]}" "$@"
}

urlenc() {  # bajt po bajtu, jen nerezervované znaky beze změny
  local LC_ALL=C s="$1" out="" c i hex
  for ((i = 0; i < ${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      [A-Za-z0-9._~-]) out+="$c" ;;
      *) printf -v hex '%%%02X' "'$c"; out+="$hex" ;;
    esac
  done
  printf '%s' "$out"
}

# 1.13.1 (#622): kontejnery přes `ps -q` + `inspect` (Docker v `ps --format` pole .ImageID nemá – šablona selhala,
# chyba šla do /dev/null a agent hlásil vždy 0 image). Řádek na kontejner, pole oddělená tabulátorem:
# runtime, ID, název, image (sha256), reference image, stav, od kdy, health, restart policy, porty, Compose projekt,
# Compose služba, Kubernetes namespace / pod, Swarm stack / služba (jen text). Docker vykresluje inspect nad mapou
# (chybějící klíč = chyba) – volitelná pole přes index; Podman nad strukturami Go (vlastní jména polí).
CT_MAX_CONTAINERS=1000
CT_LABELS='{{with .Config.Labels}}{{index . "com.docker.compose.project"}}	{{index . "com.docker.compose.service"}}	{{index . "io.kubernetes.pod.namespace"}}	{{index . "io.kubernetes.pod.name"}}	{{index . "com.docker.stack.namespace"}}	{{index . "com.docker.swarm.service.name"}}{{else}}					{{end}}'
# shellcheck disable=SC2016  # šablony Go ({{…}}, $p / $b jsou proměnné šablony, ne shellu)
CT_FMT_DOCKER='{{.Id}}	{{.Name}}	{{.Image}}	{{.Config.Image}}	{{.State.Status}}	{{.State.StartedAt}}	{{with index .State "Health"}}{{.Status}}{{end}}	{{with index .HostConfig "RestartPolicy"}}{{.Name}}{{end}}	{{with index .NetworkSettings "Ports"}}{{range $p, $b := .}}{{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{else}}{{$p}} {{end}}{{end}}{{end}}	'"$CT_LABELS"
# shellcheck disable=SC2016
CT_FMT_PODMAN='{{.Id}}	{{.Name}}	{{.Image}}	{{.ImageName}}	{{.State.Status}}	{{.State.StartedAt}}	{{.State.Health.Status}}	{{.HostConfig.RestartPolicy.Name}}	{{range $p, $b := .NetworkSettings.Ports}}{{if $b}}{{range $b}}{{.HostIP}}:{{.HostPort}}->{{$p}} {{end}}{{else}}{{$p}} {{end}}{{end}}	'"$CT_LABELS"
CT_FMT_MIN='{{.Id}}	{{.Name}}	{{.Image}}'  # nouzově (starší runtime, jiná pole): aspoň kontejner a jeho image

ct_err() { head -n 1 "$1" 2>/dev/null | tr -d '\r' | cut -c1-200; }

# $1 = runtime -> řádky kontejnerů (viz výše); chyba runtime se vypíše a vrátí nenulový kód (nikdy „0 image“)
ct_containers() {
  local rt="$1" all=() ids fmt out err
  [ -r "$CONF" ] && [ "$(conf CONTAINERS)" = all ] && all=(-a)
  err="$(mktemp)"; CT_CLEANUP+=("$err")
  if ! ids="$("$rt" ps -q --no-trunc "${all[@]}" 2>"$err")"; then
    echo "nightwarden-agent: containers: $rt ps failed: $(ct_err "$err")" >&2; return 1
  fi
  ids="$(printf '%s\n' "$ids" | grep -E '^[0-9a-f]{12,64}$' | head -n "$CT_MAX_CONTAINERS" || true)"
  [ -n "$ids" ] || return 0
  [ "$rt" = podman ] && fmt="$CT_FMT_PODMAN" || fmt="$CT_FMT_DOCKER"
  # shellcheck disable=SC2086  # ID jsou ověřené hex řetězce (grep výše), dělení na argumenty je záměr
  if ! out="$("$rt" inspect --type container --format "$fmt" $ids 2>"$err")"; then
    echo "nightwarden-agent: containers: $rt inspect (details) failed: $(ct_err "$err"), using a minimal format" >&2
    # shellcheck disable=SC2086
    if ! out="$("$rt" inspect --type container --format "$CT_FMT_MIN" $ids 2>"$err")"; then
      echo "nightwarden-agent: containers: $rt inspect failed: $(ct_err "$err")" >&2; return 1
    fi
  fi
  printf '%s\n' "$out" | awk -F '\t' -v OFS='\t' -v rt="$rt" '
    NF < 3 { next }
    { id = $3; if (id ~ /^[0-9a-f]{64}$/) id = "sha256:" id
      if (id !~ /^sha256:[0-9a-f]{64}$/ || $1 !~ /^[0-9a-f]{64}$/) next
      name = $2; sub(/^\//, "", name)
      printf "%s\t%s\t%s\t%s", rt, $1, name, id
      for (i = 4; i <= 15; i++) { v = (i <= NF ? $i : ""); if (v == "<no value>") v = ""; printf "\t%s", v }
      printf "\n" }'
}

ct_rootless_note() {  # rootless Podman jiných uživatelů nečteme (museli bychom spouštět podman jako ten uživatel)
  local d u
  for d in "${ROOT}"/home/*/.local/share/containers/storage/overlay-containers; do
    [ -d "$d" ] || continue
    u="${d#"${ROOT}"/home/}"; u="${u%%/*}"
    [ -n "$(find "$d" -mindepth 1 -maxdepth 1 ! -name 'containers.json*' -print -quit 2>/dev/null)" ] || continue
    echo "nightwarden-agent: containers: rootless Podman of user $u not read (would need to run podman as that user), skipped"
  done
  return 0
}

# Kontejnery -> "<počet kontejnerů> <sha256:id> <runtime>" na image (jen ověřená ID, nejvýš CT_MAX_IMAGES)
ct_images() {  # $1 = soubor s řádky kontejnerů
  awk -F '\t' '{ k = $4 " " $1; n[k]++ } END { for (k in n) print n[k], k }' "$1" | sort -k2 | head -n "$CT_MAX_IMAGES"
}

# Seznam pro server: {"images": [...], "containers": [...]} (porty, Compose, stav; hodnoty jen přes jstr)
ct_listing() {  # $1 = runtime pro tagy podle image (soubor list), $2 = soubor kontejnerů
  local list="$1" cts="$2" n id rt first f
  printf '{"images":['
  first=1
  while read -r n id rt; do
    ct_id_ok "$id" || continue
    [ -n "$first" ] || printf ','
    first=""
    printf '{"digest":"%s","containers":%d,"tags":[' "$id" "$n"
    ct_tags "$rt" "$id" | { t1=1; while IFS= read -r tag; do [ -n "$t1" ] || printf ','; t1=""; jstr "$tag"; done; }
    printf ']}'
  done <"$list"
  printf '],"containers":['
  first=1
  # oddělovač \037 místo tabulátoru: tabulátor je pro read bílý znak a prázdná pole (health…) by se slila
  while IFS=$'\037' read -r -a f; do
    [ "${#f[@]}" -ge 4 ] || continue
    [ -n "$first" ] || printf ','
    first=""
    printf '{"runtime":%s,"id":%s,"name":%s,"image":%s,"ref":%s,"state":%s,"started":%s,"health":%s,"restart":%s,"ports":%s,"compose_project":%s,"compose_service":%s,"k8s_namespace":%s,"k8s_pod":%s,"swarm_stack":%s,"swarm_service":%s}' \
      "$(jstr "${f[0]}")" "$(jstr "${f[1]}")" "$(jstr "${f[2]}")" "$(jstr "${f[3]}")" "$(jstr "${f[4]:-}")" \
      "$(jstr "${f[5]:-}")" "$(jstr "${f[6]:-}")" "$(jstr "${f[7]:-}")" "$(jstr "${f[8]:-}")" "$(jstr "${f[9]:-}")" \
      "$(jstr "${f[10]:-}")" "$(jstr "${f[11]:-}")" "$(jstr "${f[12]:-}")" "$(jstr "${f[13]:-}")" \
      "$(jstr "${f[14]:-}")" "$(jstr "${f[15]:-}")"
  done < <(tr '\t' '\037' <"$cts")
  printf ']}'
}

# Objevení na všech runtime do $1/cts a $1/list; 1 = žádný runtime nebo chyba (nic se neposílá – server by jinak
# odpojil všechny image)
ct_discover() {  # $1 = pracovní složka
  local w="$1" rts rt failed=0
  rts="$(ct_runtimes)" || { echo "nightwarden-agent: containers: no docker / podman found"; return 1; }
  : >"$w/cts"
  for rt in $rts; do
    ct_containers "$rt" >>"$w/cts" || failed=1
  done
  ct_rootless_note
  [ "$failed" = 0 ] || return 2
  ct_images "$w/cts" >"$w/list"
}

containers_payload() {  # `payload --containers`: co by se poslalo (nic neodešle, nic nečte z vrstev)
  local w rc=0
  CT_CLEANUP=()
  trap ct_cleanup EXIT
  w="$(mktemp -d)"; CT_CLEANUP+=("$w")
  ct_discover "$w" >&2 || rc=$?
  [ "$rc" = 0 ] || return 1
  ct_listing "$w/list" "$w/cts"; echo
}

ct_tags() {  # $1 = runtime, $2 = ověřené ID -> tagy po řádcích (data, ne příkazy)
  "$1" image inspect --format '{{range .RepoTags}}{{println .}}{{end}}' "$2" 2>/dev/null | awk 'NF && NR <= 10'
}

ct_size() {  # $1 = runtime, $2 = ověřené ID -> velikost v bajtech (neznámá = 0)
  local n
  n="$("$1" image inspect --format '{{.Size}}' "$2" 2>/dev/null | head -n 1)"
  [[ "$n" =~ ^[0-9]{1,15}$ ]] && echo "$n" || echo 0
}

# Obsah image z vrstev bez spuštění kontejneru: `image save` -> manifest.json -> vrstvy v pořadí, skládané jako
# overlay (whiteout `.wh.<jméno>` maže, `.wh..wh..opq` vyprázdní složku, vyšší vrstva vyhrává). 1.13.2 (#622):
# kromě dpkg / apk i RPM (databázi čte `rpm` hostitele pod uživatelem nobody, je-li), distroless (dpkg status.d)
# a aplikační balíčky jen ze souborů – pip dist-info, npm package.json v node_modules, gem specifications,
# composer installed.json; nic z image se nespouští. Z vrstvy se rozbalí jen vybrané soubory do mezisložky a do
# stromu se přesunou jen obyčejné soubory (symlink z image by vedl na soubor hostitele). Výstup = CycloneDX JSON.
CT_SELECT='^(etc/os-release|usr/lib/os-release|var/lib/dpkg/status|var/lib/dpkg/status\.d/[^/]+|lib/apk/db/installed|(var/lib/rpm|usr/lib/sysimage/rpm)/(rpmdb\.sqlite|Packages|Packages\.db))$|/site-packages/[^/]+\.dist-info/(METADATA|INSTALLER)$|(^|/)node_modules/(@[^/]+/)?[^/@.][^/]*/package\.json$|(^|/)specifications/[^/]+\.gemspec$|(^|/)vendor/composer/installed\.json$'
CT_MAX_FILES=50000  # vybraných souborů na vrstvu

ct_merge_layer() {  # $1 = vrstva (tar), $2 = strom image (<pracovní složka>/fs), $3 = mezisložka
  local layer="$1" fs="${2:?}" st="${3:?}" p dir base
  # strom je vždy podsložka fs pracovní složky agenta – nikdy nic jiného (mazání níže jen uvnitř)
  [[ "$fs" == */fs ]] && [ -d "$fs" ] && [ ! -L "$fs" ] || return 3
  tar -tf "$layer" 2>/dev/null >"$st.names" || return 3
  # whiteouty dřív než soubory vrstvy (platí pro nižší vrstvy); jen bezpečné relativní cesty
  sed 's#^\./##' "$st.names" | grep -E '(^|/)\.wh\.' | while IFS= read -r p; do
    [[ "$p" != /* ]] && [[ "/$p/" != */../* ]] || continue
    dir="${p%/*}"; [ "$dir" = "$p" ] && dir=""
    base="${p##*/}"
    if [ "$base" = .wh..wh..opq ]; then
      [ -d "${fs:?}/$dir" ] && find "${fs:?}/$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    else
      base="${base#.wh.}"
      [ -n "$base" ] && [ "$base" != . ] && [ "$base" != .. ] && rm -rf -- "${fs:?}/${dir:+$dir/}$base"
    fi
  done
  awk -v re="$CT_SELECT" '{ n = $0; sub(/^\.\//, "", n); if (n ~ re && n !~ /(^|\/)\.\.(\/|$)/ && n !~ /^\//) print }' \
    "$st.names" | head -n "$CT_MAX_FILES" >"$st.sel"
  [ -s "$st.sel" ] || return 0
  mkdir -p "$st"
  tar -xf "$layer" -C "$st" --no-same-owner --no-same-permissions --no-wildcards -T "$st.sel" 2>/dev/null || true
  (cd "$st" && find . -type f -print) | sed 's#^\./##' | while IFS= read -r p; do
    dir="${p%/*}"; [ "$dir" = "$p" ] && dir="."
    mkdir -p -- "${fs:?}/$dir" && mv -f -- "$st/$p" "${fs:?}/$p"
  done
  find "$st" -mindepth 1 -delete 2>/dev/null || true
}

ct_rpm_list() {  # $1 = strom image -> "jméno<TAB><TAB>verze" (s epochou jako agent na hostiteli); 5 = rpm chybí / nečte
  local fs="$1" d db="" q out pre=() rc backend
  for d in usr/lib/sysimage/rpm var/lib/rpm; do
    if [ -f "$fs/$d/rpmdb.sqlite" ] || [ -f "$fs/$d/Packages" ] || [ -f "$fs/$d/Packages.db" ]; then db="$fs/$d"; break; fi
  done
  [ -n "$db" ] || return 1
  command -v rpm >/dev/null 2>&1 || return 5
  q="$(mktemp -d)"; CT_CLEANUP+=("$q")
  cp -- "$db"/* "$q/" 2>/dev/null || return 5
  # databáze z image je cizí vstup: jako root ji rpm čte pod uživatelem nobody (setpriv), vždy s časovým limitem
  if [ "$(id -u)" = 0 ] && command -v setpriv >/dev/null 2>&1; then
    chown -R 65534:65534 "$q" && pre=(setpriv --reuid=65534 --regid=65534 --clear-groups --)
  fi
  local qf='%{NAME}\t\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n'
  for backend in "" bdb_ro; do  # starší image (RHEL 7 / 8): Berkeley DB, novější rpm ji čte jen přes bdb_ro
    rc=0
    if [ -n "$backend" ]; then
      out="$(timeout "$CT_TIMEOUT" "${pre[@]}" rpm --dbpath "$q" --define "_db_backend $backend" -qa --qf "$qf" 2>/dev/null)" || rc=$?
    else
      out="$(timeout "$CT_TIMEOUT" "${pre[@]}" rpm --dbpath "$q" -qa --qf "$qf" 2>/dev/null)" || rc=$?
    fi
    if [ "$rc" = 0 ] && [ -n "$out" ]; then
      printf '%s\n' "$out" | awk -F '\t' 'NF >= 3 && $1 != "gpg-pubkey"'
      return 0
    fi
  done
  return 5
}

ct_lang_list() {  # $1 = strom image -> "jméno<TAB><TAB>verze<TAB>typ" (pypi / npm / gem / composer), jen soubory
  local fs="$1" m inst p rel name ver f
  find "$fs" -path '*/site-packages/*.dist-info/METADATA' -type f 2>/dev/null | head -n "$LANG_MAX" | while IFS= read -r m; do
    inst="$(head -c 64 "${m%/METADATA}/INSTALLER" 2>/dev/null | head -n1 | tr -d '\r')"
    case "$inst" in pip|uv|poetry) ;; *) continue ;; esac  # balíčky distribuce (bez INSTALLER / debian) jsou v OS
    head -n 40 "$m" | awk -F ': ' '$1 == "Name" && n == "" { n = $2 } $1 == "Version" && v == "" { v = $2 }
      END { gsub(/\r/, "", n); gsub(/\r/, "", v); if (n != "" && v != "") print tolower(n) "\t\t" v "\tpypi" }'
  done
  find "$fs" -path '*/node_modules/*' -name package.json -type f 2>/dev/null | head -n "$LANG_MAX" | while IFS= read -r p; do
    rel="${p%/package.json}"; name="${rel##*/node_modules/}"
    [[ "$name" =~ ^(@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || continue
    ver="$(head -c 65536 "$p" | tr '\n' ' ' | sed -n 's/^[^{]*{.*"version"[[:space:]]*:[[:space:]]*"\([0-9][^"]*\)".*$/\1/p' | head -n1)"
    [ -n "$ver" ] && printf '%s\t\t%s\tnpm\n' "$name" "$ver"
  done
  find "$fs" -path '*/specifications/*.gemspec' -type f 2>/dev/null | head -n "$LANG_MAX" | sed 's#.*/##; s/\.gemspec$//' |
    awk '{ if (match($0, /-[0-9]/)) { name = substr($0, 1, RSTART - 1); rest = substr($0, RSTART + 1)
           split(rest, a, "-"); print name "\t\t" a[1] "\tgem" } }'
  find "$fs" -path '*/vendor/composer/installed.json' -type f 2>/dev/null | head -n 20 | while IFS= read -r f; do
    head -c 4194304 "$f" | awk '
      /"name"[[:space:]]*:/ { if (match($0, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) { s = substr($0, RSTART, RLENGTH)
          sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); name = s } }
      /"version"[[:space:]]*:/ { if (name != "" && match($0, /"version"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
          s = substr($0, RSTART, RLENGTH); sub(/^"version"[[:space:]]*:[[:space:]]*"v?/, "", s); sub(/"$/, "", s)
          if (name ~ /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/) print name "\t\t" s "\tcomposer"; name = "" } }'
  done
}

ct_layers_sbom() {  # $1 = runtime, $2 = ověřené ID, $3 = pracovní složka; 0 = SBOM na stdout (jen s kopií)
  local rt="$1" id="$2" w="$3" layer list
  # jen GNU tar: busybox tar (Alpine hostitel) neumí spolehlivě --no-same-owner / --no-same-permissions ani -T
  # – raději žádná data než chybná (review #417)
  tar --version 2>/dev/null | head -n 1 | grep -q 'GNU tar' || return 6
  mkdir -p "$w/fs" "$w/x"
  ct_slow "$rt" image save "$id" >"$w/img.tar" 2>/dev/null || return 3
  tar -xf "$w/img.tar" -C "$w/x" manifest.json 2>/dev/null || return 3
  list="$(tr -d '\n' <"$w/x/manifest.json" | grep -o '"Layers"[[:space:]]*:[[:space:]]*\[[^]]*\]' | head -n 1 |
          sed 's/^"Layers"[^[]*//' | grep -o '"[^"]*"' | tr -d '"')" || return 3
  for layer in $list; do
    # cesta vrstvy z manifestu jen jako bezpečný relativní název uvnitř archivu
    [[ "$layer" =~ ^[A-Za-z0-9._/-]+$ ]] && [[ "$layer" != *..* ]] && [[ "$layer" != /* ]] || return 3
    tar -xf "$w/img.tar" -C "$w/x" -- "$layer" 2>/dev/null || return 3
    ct_merge_layer "$w/x/$layer" "$w/fs" "$w/stage" || { rm -f "$w/x/$layer"; return 3; }
    rm -f "$w/x/$layer"
  done
  rm -f "$w/img.tar"
  ct_fs_sbom "$w" "$id"
}

# Strom vybraných souborů obrazu ($1/fs – ze čtení kontejneru nebo z vrstev kopie) -> CycloneDX na stdout; 4 = nic
ct_fs_sbom() {  # $1 = pracovní složka, $2 = ověřené ID (jen do hlášek)
  local w="$1" id="$2" osid osver f n rc
  f="$w/fs/etc/os-release"; [ -f "$f" ] || f="$w/fs/usr/lib/os-release"
  osid="$( [ -f "$f" ] && sed -n 's/^ID="\{0,1\}\([a-z0-9._-]*\)"\{0,1\}$/\1/p' "$f" | head -n 1)"
  osver="$( [ -f "$f" ] && sed -n 's/^VERSION_ID="\{0,1\}\([A-Za-z0-9._-]*\)"\{0,1\}$/\1/p' "$f" | head -n 1)"
  : >"$w/pkgs.tsv"
  if [ -f "$w/fs/var/lib/dpkg/status" ] || [ -d "$w/fs/var/lib/dpkg/status.d" ]; then
    { if [ -f "$w/fs/var/lib/dpkg/status" ]; then cat "$w/fs/var/lib/dpkg/status"; echo; fi
      for f in "$w/fs/var/lib/dpkg/status.d"/*; do if [ -f "$f" ]; then cat "$f"; echo; fi; done; } |
    awk -v RS= -F '\n' '{ name = ver = src = ""; ok = 0
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^Package: /) name = substr($i, 10)
          else if ($i ~ /^Version: /) ver = substr($i, 10)
          else if ($i ~ /^Source: /) { src = substr($i, 9); sub(/ .*/, "", src) }
          else if ($i ~ /^Status: .* installed$/) ok = 1
          else if ($i ~ /^Status: /) ok = -1 }
        # distroless status.d: záznamy bez Status = nainstalované
        if (ok >= 0 && name != "" && ver != "" && !seen[name]++) print name "\t" src "\t" ver "\tdeb" }' >>"$w/pkgs.tsv"
    [ -n "$osid" ] || osid=debian
  elif [ -f "$w/fs/lib/apk/db/installed" ]; then
    awk -v RS= -F '\n' '{ name = ver = src = ""
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^P:/) name = substr($i, 3); else if ($i ~ /^V:/) ver = substr($i, 3)
          else if ($i ~ /^o:/) src = substr($i, 3) }
        if (name != "" && ver != "") print name "\t" src "\t" ver "\tapk" }' "$w/fs/lib/apk/db/installed" >>"$w/pkgs.tsv"
    [ -n "$osid" ] || osid=alpine
  else
    rc=0; ct_rpm_list "$w/fs" >"$w/rpm.tsv" || rc=$?
    case "$rc" in
      0) awk -F '\t' -v OFS='\t' '{ print $1, "", $3, "rpm" }' "$w/rpm.tsv" >>"$w/pkgs.tsv" ;;
      5) echo "nightwarden-agent: containers: ${id:7:12}: RPM image – OS packages need rpm on this machine (or syft / trivy); application packages only" >&2 ;;
    esac
  fi
  ct_lang_list "$w/fs" | head -n "$LANG_MAX" >>"$w/pkgs.tsv"
  n="$(grep -c . "$w/pkgs.tsv" || true)"
  [ "${n:-0}" -gt 0 ] || return 4  # nic: jen se syft / trivy
  ct_cyclonedx "$osid" "$osver" <"$w/pkgs.tsv"
}

# stdin TSV "jméno<TAB>zdroj<TAB>verze<TAB>typ" -> CycloneDX 1.5. OS balíčky (deb / apk / rpm) s purl
# pkg:<typ>/<distro>/<jméno>@<verze>?distro=<id>-<verze>, aplikační (pypi / npm / gem / composer) pkg:<typ>/<jméno>@<verze>;
# známé os-release = komponenta operating-system (server z ní určí OS image; bez ní „OS neznámý“, distroless / scratch)
ct_cyclonedx() {  # $1 = ID distribuce (prázdné = neznámý OS), $2 = VERSION_ID
  awk -F '\t' -v os="$1" -v ver="$2" -v agent="$AGENT_VERSION" '
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[\001-\037\177]/, "", s); return s }
    function pe(s,   out, i, c) { out = ""; for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
        out = out (c ~ /[A-Za-z0-9._~+:-]/ ? c : sprintf("%%%02X", ord[c])) } return out }
    function path(s,   parts, k, j, out) { k = split(s, parts, "/"); out = ""
        for (j = 1; j <= k; j++) out = out (j > 1 ? "/" : "") pe(parts[j]); return out }
    BEGIN { ORS = ""; for (i = 0; i < 256; i++) ord[sprintf("%c", i)] = i
      print "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"metadata\":{\"tools\":[{\"name\":\"nightwarden-agent\",\"version\":\"" agent "\"}]},\"components\":["; n = 0
      if (os != "") { print "{\"type\":\"operating-system\",\"name\":\"" esc(os) "\",\"version\":\"" esc(ver) "\"}"; n = 1 } }
    $1 != "" && $3 != "" && $4 != "" { t = $4
      if (t == "deb" || t == "apk" || t == "rpm") {
        if (os == "") next
        q = (ver != "" ? "?distro=" pe(os "-" ver) : "")
        if (t != "rpm" && $2 != "" && $2 != $1) q = q (q == "" ? "?" : "&") "upstream=" pe($2)
        purl = "pkg:" t "/" pe(os) "/" pe($1) "@" pe($3) q
      } else if (t == "npm" || t == "composer") purl = "pkg:" t "/" path($1) "@" pe($3)
      else if (t == "pypi" || t == "gem") purl = "pkg:" t "/" pe($1) "@" pe($3)
      else next
      if (n++) print ","
      print "{\"type\":\"library\",\"name\":\"" esc($1) "\",\"version\":\"" esc($3) "\",\"purl\":\"" purl "\"}" }
    END { print "]}\n" }'
}

# 1.13.2 (#622): agent obrazy jen ČTE – výchozí je čtení souborů přímo z kořene běžícího
# kontejneru přes /proc/<pid>/root (vrstvy skládá jádro, funguje pro overlay2, snapshoty containerd i Podman).
# Z něj se do pracovní složky agenta zkopírují jen vybrané malé soubory metadat (os-release, databáze balíčků,
# METADATA / package.json…), s limitem počtu a velikosti. Bezpečnost: find -xdev (jen souborový systém kontejneru,
# ne svazky, /proc, /sys), čte se jen obyčejný soubor, který po otevření leží na stejném zařízení jako kořen
# kontejneru (symlink ven = jiné zařízení = přeskočit; kontrola i čtení na stejném otevřeném souboru), každé čtení
# s časovým limitem, nice / ionice. Kopie obrazu (`image save`), syft a trivy jen s `configure --containers-copy`.
CT_DIRECT_FILES=5000                 # vybraných souborů na kontejner
CT_FILE_MAX=$((4 * 1024 * 1024))     # bajtů z jednoho souboru (databáze RPM bývá desítky MB – viz CT_RPM_MAX)
CT_RPM_MAX=$((256 * 1024 * 1024))
CT_DIRECT_TOTAL=$((512 * 1024 * 1024))
CT_PROC="${PCVE_PROC:-/proc}"          # PCVE_PROC / PCVE_HOSTROOT jen pro testy
CT_HOSTROOT="${PCVE_HOSTROOT:-/}"

ct_read_file() {  # $1 = cesta pod /proc/<pid>/root, $2 = zařízení kořene, $3 = max bajtů -> obsah na stdout
  timeout 20 bash -c 'exec 9<"$1" || exit 1
    [ "$(stat -L -c "%d %F" /dev/fd/9 2>/dev/null)" = "$2 regular file" ] || exit 1
    head -c "$3" <&9' _ "$1" "$2" "$3" 2>/dev/null
}

ct_direct_sbom() {  # $1 = runtime, $2 = ověřené ID obrazu, $3 = pracovní složka, $4 = soubor kontejnerů; 0 = SBOM
  local rt="$1" id="$2" w="$3" cts="$4" cid pid root dev rel max total=0 sz
  cid="$(awk -F '\t' -v id="$id" -v rt="$rt" '$1 == rt && $4 == id && $6 == "running" { print $2; exit }' "$cts")"
  [[ "$cid" =~ ^[0-9a-f]{64}$ ]] || return 7  # žádný běžící kontejner obrazu (zastavené jen s kopií)
  pid="$("$rt" inspect --type container --format '{{.State.Pid}}' "$cid" 2>/dev/null | head -n 1)"
  [[ "$pid" =~ ^[1-9][0-9]{0,9}$ ]] && [ "$pid" != 1 ] || return 8
  root="$CT_PROC/$pid/root"
  dev="$(stat -L -c %d "$root/" 2>/dev/null)" || return 8
  # kořen kontejneru na stejném zařízení jako kořen hostitele (privilegovaný / --rootfs /) = nečíst nic
  [ -n "$dev" ] && [ "$dev" != "$(stat -c %d "$CT_HOSTROOT" 2>/dev/null)" ] || return 8
  mkdir -p "$w/fs"
  ct_slow find "$root/" -xdev \( -path "$root/proc" -o -path "$root/sys" -o -path "$root/dev" \) -prune \
    -o -type f -printf '%P\n' 2>/dev/null |
    awk -v re="$CT_SELECT" '$0 ~ re && $0 !~ /(^|\/)\.\.(\/|$)/' | head -n "$CT_DIRECT_FILES" >"$w/sel" || true
  while IFS= read -r rel; do
    case "$rel" in */*) mkdir -p -- "$w/fs/${rel%/*}" ;; esac
    case "$rel" in */rpm/*) max="$CT_RPM_MAX" ;; *) max="$CT_FILE_MAX" ;; esac
    ct_read_file "$root/$rel" "$dev" "$max" >"$w/fs/$rel" || { rm -f -- "$w/fs/$rel"; continue; }
    sz="$(stat -c %s "$w/fs/$rel" 2>/dev/null || echo 0)"
    total=$((total + sz))
    [ "$total" -le "$CT_DIRECT_TOTAL" ] || break
  done <"$w/sel"
  ct_fs_sbom "$w" "$id"
}

ct_sbom() {  # $1 = runtime, $2 = ověřené ID, $3 = výstupní soubor, $4 = soubor kontejnerů, $5 = 1 = kopie povolená
  local rt="$1" id="$2" out="$3" w rc=0
  w="$(mktemp -d "${out%/*}/sbom.XXXXXX")"  # v pracovní složce běhu (ne /tmp); syft / trivy tam mají i TMPDIR
  if [ "${5:-0}" != 1 ]; then
    ct_direct_sbom "$rt" "$id" "$w" "$4" >"$out" || rc=$?
    rm -rf -- "${w:?}"
    [ "$rc" = 0 ] && [ -s "$out" ] || return "${rc/#0/5}"
    return 0
  fi
  if command -v syft >/dev/null 2>&1 &&
     TMPDIR="$w" ct_slow syft -q "$rt:$id" -o cyclonedx-json >"$out" 2>/dev/null && [ -s "$out" ]; then
    rm -rf "$w"; return 0; fi
  if command -v trivy >/dev/null 2>&1 &&
     TMPDIR="$w" ct_slow trivy image --quiet --format cyclonedx --skip-db-update --offline-scan --image-src "$rt" "$id" \
       >"$out" 2>/dev/null && [ -s "$out" ]; then rm -rf "$w"; return 0; fi
  ct_layers_sbom "$rt" "$id" "$w" >"$out" || rc=$?
  rm -rf "$w"
  [ "$rc" = 0 ] && [ -s "$out" ] || return "${rc/#0/5}"
}

ct_post() {  # $1 = cesta API (+ query), $2 = soubor s tělem, $3 = soubor pro odpověď -> HTTP kód na stdout
  local url key ca hdr code
  url="$(conf URL)"; key="$(conf KEY)"; ca="$(conf CA)"
  hdr="$(mktemp)"
  printf 'Authorization: Bearer %s\nContent-Type: application/json\nUser-Agent: nightwarden-agent/%s\n' \
    "$key" "$AGENT_VERSION" >"$hdr"
  code="$(curl --silent --show-error --proto =https --proto-redir =https --connect-timeout 20 --max-time 300 \
          --header @"$hdr" ${ca:+--cacert "$ca"} --data-binary @"$2" --output "$3" --write-out '%{http_code}' \
          "${url%/}$1")" || code="000"
  rm -f "$hdr"
  echo "$code"
}

containers_send() {
  local rt w n id q code size need_kb deadline rc copy=0 max_bytes="$CT_MAX_BYTES" gb
  CT_SENT=0; CT_SKIPPED=0; CT_SUMMARY=""  # globální: shrnutí vypíše i úklid při nečekaném konci (#622)
  [ "$(conf CONTAINERS_COPY 2>/dev/null || true)" = 1 ] && copy=1  # kopie obrazu jen na výslovné přání
  gb="$(conf CONTAINERS_MAX_GB 2>/dev/null || true)"
  [[ "$gb" =~ ^[1-9][0-9]?$ ]] && max_bytes=$((gb * 1024 * 1024 * 1024))
  command -v docker >/dev/null 2>&1 || command -v podman >/dev/null 2>&1 || { echo "nightwarden-agent: containers: no docker / podman found"; return 0; }
  ct_lock || { echo "nightwarden-agent: containers: another run is in progress, skipped"; return 0; }
  trap ct_cleanup EXIT  # jediný trap (podshell, viz send) hned po zámku: zámek mkdir i pracovní složka
  deadline=$(( $(date +%s) + CT_BUDGET ))
  w="$(ct_workdir)" || { echo "nightwarden-agent: containers: cannot create a work directory" >&2; return 0; }
  CT_CLEANUP+=("$w")
  rc=0
  ct_discover "$w" || rc=$?
  if [ "$rc" != 0 ]; then  # chyba runtime: nic neposílat (prázdný seznam by na serveru odpojil všechny image)
    [ "$rc" = 1 ] || echo "nightwarden-agent: containers: not reported this run (see the error above)" >&2
    return 0
  fi
  ct_listing "$w/list" "$w/cts" >"$w/images.json"
  CT_SUMMARY="$(wc -l <"$w/cts") containers, $(wc -l <"$w/list") images"
  code="$(ct_post /api/v1/agent/containers "$w/images.json" "$w/resp")"
  case "$code" in 2??) ;; *) echo "nightwarden-agent: containers: server answered HTTP $code: $(cat "$w/resp")" >&2
                            CT_SUMMARY="$CT_SUMMARY (list not accepted)"; ct_summary; return 0 ;; esac
  for id in $(grep -o 'sha256:[0-9a-f]\{64\}' "$w/resp" | sort -u | head -n "$CT_MAX_IMAGES"); do
    ct_id_ok "$id" || continue
    n="$(awk -v id="$id" '$2 == id { print $1; exit }' "$w/list")"
    rt="$(awk -v id="$id" '$2 == id { print $3; exit }' "$w/list")"
    [ -n "$n" ] && [ -n "$rt" ] || continue  # server smí žádat jen o image z našeho seznamu
    if [ "$(date +%s)" -ge "$deadline" ]; then  # zbytek v příštím běhu (server ho vrátí v need znovu)
      echo "nightwarden-agent: containers: time budget ($CT_BUDGET s) used, the rest next run"; break
    fi
    if [ "$copy" = 1 ]; then  # jen s --containers-copy: dočasná kopie obrazu na disku (limit velikosti a místa)
      size="$(ct_size "$rt" "$id")"
      if [ "$size" -gt "$max_bytes" ]; then
        echo "nightwarden-agent: containers: ${id:7:12} larger than $((max_bytes / 1024 / 1024 / 1024)) GB, skipped – raise it with configure --containers-max-gb, or install syft"
        CT_SKIPPED=$((CT_SKIPPED + 1)); continue
      fi
      need_kb=$(( (size > 0 ? size : 256 * 1024 * 1024) * 2 / 1024 ))  # 2× velikost image (neznámá = 512 MB)
      if [ "$(ct_free_kb "$w")" -lt "$need_kb" ]; then
        echo "nightwarden-agent: containers: ${id:7:12}: not enough free space in ${w%/*} (need $((need_kb / 1024)) MB), skipped"
        CT_SKIPPED=$((CT_SKIPPED + 1)); continue
      fi
    fi
    rc=0
    ct_sbom "$rt" "$id" "$w/sbom.json" "$w/cts" "$copy" || rc=$?
    if [ "$rc" != 0 ]; then
      case "$rc" in
        6) echo "nightwarden-agent: containers: ${id:7:12}: reading layers needs GNU tar (install tar, syft or trivy)" ;;
        7) echo "nightwarden-agent: containers: ${id:7:12}: cannot read layers directly (no running container of this image), SBOM skipped – enable configure --containers-copy" ;;
        8) echo "nightwarden-agent: containers: ${id:7:12}: cannot read the container's files directly ($rt), SBOM skipped – enable configure --containers-copy" ;;
        *) echo "nightwarden-agent: containers: ${id:7:12}: no package data found in the image (other formats: configure --containers-copy with syft or trivy)" ;;
      esac
      CT_SKIPPED=$((CT_SKIPPED + 1)); continue
    fi
    q="?digest=$id&containers=$n"
    while IFS= read -r tag; do q="$q&tag=$(urlenc "$tag")"; done < <(ct_tags "$rt" "$id")
    code="$(ct_post "/api/v1/agent/containers/sbom$q" "$w/sbom.json" "$w/resp")"
    case "$code" in
      2??) CT_SENT=$((CT_SENT + 1)) ;;
      *) echo "nightwarden-agent: containers: ${id:7:12}: server answered HTTP $code: $(cat "$w/resp")" >&2 ;;
    esac
  done
  ct_summary
  rm -rf "$w"
}

# --------------------------------------------------------------------------- instalace

# Ohlášení instalace (1.1.1): server u klíče ukáže „Installed but never reported“, když pak hlášení nepřijde.
# Klíč jen v souboru s hlavičkou (ne na příkazové řádce). Nepovede se: jen varování, instalace pokračuje.
hello() {  # $1 = URL, $2 = klíč, $3 = CA
  local hdr code
  hdr="$(mktemp)"
  printf 'Authorization: Bearer %s\nUser-Agent: nightwarden-agent/%s\n' "$2" "$AGENT_VERSION" >"$hdr"
  code="$(curl --silent --proto =https --proto-redir =https --connect-timeout 20 --max-time 30 --header @"$hdr" \
          ${3:+--cacert "$3"} --data-binary '{}' --output /dev/null --write-out '%{http_code}' \
          "${1%/}/api/v1/agent/hello" 2>/dev/null)" || code="000"
  rm -f "$hdr"
  case "$code" in
    2??) ;;
    *) echo "nightwarden-agent: warning: install check with ${1%/} failed (HTTP $code); the first report shows why" >&2 ;;
  esac
}

# Klíč agenta: --key (starší příkazy), --key-file, proměnná NW_AGENT_KEY, jinak dotaz na terminálu bez echa.
# Klíč nikdy jako argument jiného procesu, do výstupu ani do logu (jen builtiny bash: read, printf, case).
read_key() {  # $1 = --key, $2 = --key-file; výsledek v proměnné KEY_VALUE
  local k="$1"
  if [ -z "$k" ] && [ "$2" = "-" ]; then
    # #348 (1.5.0): klíč / jednorázový token ze stdin (`printf '%s\n' TOKEN | sudo bash nightwarden-agent.sh install
    # … --key-file -`) – ne jako argument procesu; jen se staženým skriptem (při `curl | bash` je stdin skript)
    [ ! -t 0 ] || die "--key-file -: pipe the key to stdin (or run without --key-file to be asked)"
    IFS= read -r k || true
  elif [ -z "$k" ] && [ -n "$2" ]; then
    # jen obyčejný soubor (ne symlink), který nečte nikdo jiný (0600 / 0400); po instalaci se nemaže
    [ ! -L "$2" ] || die "--key-file $2 is a symlink; use the file itself"
    [ -f "$2" ] && [ -r "$2" ] || die "--key-file $2 not readable"
    local mode
    mode="$(stat -c '%a' "$2" 2>/dev/null)" || die "--key-file $2: cannot read its permissions"
    case "$mode" in
      [0-7]00|[0-7][0-7]00) ;;
      *) die "--key-file $2 is readable by others (mode $mode); run: chmod 600 $2" ;;
    esac
    IFS= read -r k <"$2" || true
  fi
  if [ -z "$k" ] && [ -n "${NW_AGENT_KEY:-}" ]; then k="$NW_AGENT_KEY"; fi
  unset NW_AGENT_KEY  # nedědí ho nic, co se spustí potom
  if [ -z "$k" ] && { : </dev/tty; } 2>/dev/null; then
    printf 'Agent key (pcve_..., input hidden): ' >/dev/tty
    IFS= read -rs k </dev/tty || true
    printf '\n' >/dev/tty
  fi
  k="${k//[[:space:]]/}"
  [ -n "$k" ] || die "no agent key: run on a terminal (it asks), or use --key-file FILE or NW_AGENT_KEY"
  case "$k" in pcve_*_*) ;; *) die "the agent key must look like pcve_…_… (Add machine shows it)";; esac
  case "$k" in *[!A-Za-z0-9_-]*) die "the agent key contains unexpected characters";; esac
  KEY_VALUE="$k"
}

install_agent() {
  local url="" key="" keyfile="" ca="" offline="" dir="" prefix="" interval="$DEFAULT_INTERVAL" containers=0 services=1 java=1 apps=1 hardware=1 binaries=1 hostchecks=1 hypervisor=1
  local au=off audelay=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --no-services) services=0; shift ;;            # #611: bez stavu služeb a portů
      --no-java) java=0; shift ;;                    # #678: bez Java knihoven
      --no-apps) apps=0; shift ;;                    # #678 bod 2: bez ručně instalovaných aplikací
      --no-hardware) hardware=0; shift ;;            # #678: bez výrobce, modelu a BIOSu
      --no-binaries) binaries=0; shift ;;            # #678 bod 3: bez Go / Rust / .NET / conda
      --no-host-checks) hostchecks=0; shift ;;       # #678 bod 6: bez CPU, DKMS a zdrojů balíčků
      --no-hypervisor) hypervisor=0; shift ;;        # #678 bod 7: bez seznamu hostů Proxmox / libvirt
      --auto-update) au=on; shift ;;                 # #623: automatické aktualizace (jen podepsané verze)
      --auto-update=remote) au=remote; shift ;;      # … a server je smí vypnout / zapnout na dálku
      --auto-update-delay) audelay="${2:-}"; shift 2 ;;
      --offline) offline=1; shift ;;
      --containers) containers=1; shift ;;
      --interval) interval="${2:-}"; shift 2 ;;
      --dir) dir="${2:-}"; shift 2 ;;
      --key-prefix) prefix="${2:-}"; shift 2 ;;
      --url) url="${2:-}"; shift 2 ;;
      --key) key="${2:-}"; shift 2 ;;
      --key-file) keyfile="${2:-}"; shift 2 ;;
      --ca) ca="${2:-}"; shift 2 ;;
      *) die "unknown option $1" ;;
    esac
  done
  [ "$(id -u)" = 0 ] || die "install must run as root (sudo)"
  valid_interval "$interval" || die "--interval must be one of: $INTERVALS"
  if [ -n "$offline" ]; then install_offline "$dir" "$key" "$keyfile" "$prefix" "$interval"; return; fi
  case "$url" in https://*) ;; *) die "--url must start with https://";; esac
  read_key "$key" "$keyfile"
  key="$KEY_VALUE"
  [ -z "$ca" ] || [ -r "$ca" ] || die "--ca file $ca not readable"
  command -v curl >/dev/null || die "curl is required"

  url="${url%/}"
  hello "$url" "$key" "$ca"
  # vždy přes $BIN.new vedle cíle (adresář patří rootovi, žádný soubor v /tmp) a atomické přejmenování:
  # přerušené stažení nikdy nenechá poškozeného agenta
  if [ -f "${BASH_SOURCE[0]:-}" ] && grep -q 'nightwarden-agent' "${BASH_SOURCE[0]}"; then
    install -m 0755 -o root -g root "${BASH_SOURCE[0]}" "$BIN.new"
    mv -f "$BIN.new" "$BIN"
  else  # spuštěno přes rouru (curl … | bash): skript stáhnout znovu, jen stejnou verzi (#125)
    fetch_agent "$url" "$ca" same
  fi
  [ -z "$audelay" ] || [[ "$audelay" =~ ^([0-9]|1[0-4])$ ]] || die "--auto-update-delay must be 0–14 (days)"
  printf 'URL=%s\nKEY=%s\nCA=%s\nINTERVAL=%s\nCONTAINERS=%s\nSERVICES=%s\nAUTO_UPDATE=%s\nAUTO_UPDATE_DELAY=%s\nJAVA=%s\nAPPS=%s\nHARDWARE=%s\nBINARIES=%s\nHOSTCHECKS=%s\nHYPERVISOR=%s\n' \
    "$url" "$key" "$ca" "$interval" "$containers" "$services" "$au" "${audelay:-$AU_DEFAULT_DELAY}" "$java" "$apps" "$hardware" "$binaries" "$hostchecks" "$hypervisor" >"$CONF"
  [ "$services" = 0 ] || echo "nightwarden-agent: reports running services and listening ports (read-only); disable: sudo nightwarden-agent configure --no-services"
  chmod 0600 "$CONF"; chown root:root "$CONF"
  if [ -e "$ROOT/etc/$LEGACY.conf" ] || [ -e "$ROOT/usr/local/sbin/$LEGACY" ]; then
    remove_legacy
    echo "nightwarden-agent: replaced the previous project-cve-agent (same machine, same asset)"
  fi

  schedule "$interval"
}

# Offline instalace (1.2.0): bez sítě a bez curl; v konfiguraci jen složka a prefix klíče (tajemství klíče se na
# izolovaný stroj neukládá). $1 = složka, $2 = --key, $3 = --key-file, $4 = --key-prefix, $5 = --interval
install_offline() {
  local dir="$1" prefix="$4" interval="${5:-$DEFAULT_INTERVAL}"
  [ -n "$dir" ] || die "--offline needs --dir /path/to/reports"
  case "$dir" in /*) ;; *) die "--dir must be an absolute path";; esac
  if [ -z "$prefix" ]; then
    read_key "$2" "$3"
    prefix="$(key_prefix_of "$KEY_VALUE")"
    KEY_VALUE=""
  fi
  case "$prefix" in *[!0-9a-f]*|"") die "invalid key prefix";; esac
  [ "${#prefix}" = 8 ] || die "invalid key prefix"
  if [ ! -d "$dir" ]; then
    mkdir -p -m 0700 "$dir"
  fi
  if [ -f "${BASH_SOURCE[0]:-}" ] && grep -q 'nightwarden-agent' "${BASH_SOURCE[0]}"; then
    install -m 0755 -o root -g root "${BASH_SOURCE[0]}" "$BIN.new"
    mv -f "$BIN.new" "$BIN"
  else
    die "offline install needs the script as a file: bash nightwarden-agent.sh install --offline …"
  fi
  printf 'MODE=offline\nDIR=%s\nKEY_PREFIX=%s\nINTERVAL=%s\n' "$dir" "$prefix" "$interval" >"$CONF"
  chmod 0600 "$CONF"; chown root:root "$CONF"
  RW_DIR="$dir" schedule "$interval"  # ProtectSystem=strict: zápis jen do složky s hlášeními
}

valid_interval() {  # #290: jen hodnota z INTERVALS
  case " $INTERVALS " in *" ${1:-} "*) return 0 ;; *) return 1 ;; esac
}

current_containers() {  # 1.14.0 (#622): volba kontejnerů pro aplikaci (prázdný stav „vypnuté v agentovi“)
  local v=""
  [ -r "$CONF" ] && v="$(conf CONTAINERS 2>/dev/null || true)"
  case "$v" in 1) echo on ;; all) echo all ;; *) echo off ;; esac
}

current_interval() {  # INTERVAL z konfigurace (starší instalace bez něj = denně)
  local v=""
  [ -r "$CONF" ] && v="$(conf INTERVAL 2>/dev/null || true)"
  valid_interval "$v" && echo "$v" || echo "$DEFAULT_INTERVAL"
}

# Pravidelné spuštění `run` podle intervalu (systemd timer, jinak cron); první běh hned, když $2 != norun.
# Náhodné zpoždění úměrné intervalu, ať se stroje nehlásí všechny naráz.
schedule() {
  local interval="${1:-$DEFAULT_INTERVAL}" first="${2:-run}" cal delay label m h
  case "$interval" in
    4h)  cal="*-*-* 00/4:00:00"; delay="1h"; label="every 4 hours" ;;
    12h) cal="*-*-* 00/12:00:00"; delay="3h"; label="every 12 hours" ;;
    7d)  cal="weekly"; delay="1d"; label="weekly" ;;
    *)   cal="daily"; delay="6h"; label="daily" ;;
  esac
  if command -v systemctl >/dev/null 2>&1 && [ -d "$ROOT/run/systemd/system" ]; then
    cat >"$ROOT/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=NightWarden agent (send installed software inventory)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN run
Nice=10
IOSchedulingClass=idle
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes${RW_DIR:+
ReadWritePaths=$RW_DIR}
EOF
    cat >"$ROOT/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=NightWarden agent, $label

[Timer]
OnCalendar=$cal
RandomizedDelaySec=$delay
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now $UNIT.timer >/dev/null
    [ "$first" = run ] || { systemctl restart $UNIT.timer >/dev/null; echo "nightwarden-agent: reports $label (systemd timer)"; return; }
    echo "nightwarden-agent: installed (systemd timer, $label with random delay). First report now:"
    systemctl start $UNIT.service && journalctl -u $UNIT.service -n 3 --no-pager -o cat 2>/dev/null || true
  else  # bez systemd: cron s náhodnou minutou (a hodinou v rámci intervalu)
    m=$((RANDOM % 60))
    case "$interval" in
      4h)  h="$((RANDOM % 4))-23/4"; echo "$m $h * * * root $BIN run >/dev/null 2>&1" ;;
      12h) h="$((RANDOM % 12))-23/12"; echo "$m $h * * * root $BIN run >/dev/null 2>&1" ;;
      7d)  echo "$m $((RANDOM % 24)) * * $((RANDOM % 7)) root $BIN run >/dev/null 2>&1" ;;
      *)   echo "$m $((RANDOM % 24)) * * * root $BIN run >/dev/null 2>&1" ;;
    esac >"$ROOT/etc/cron.d/$UNIT"
    chmod 0644 "$ROOT/etc/cron.d/$UNIT"
    [ "$first" = run ] || { echo "nightwarden-agent: reports $label (cron)"; return; }
    echo "nightwarden-agent: installed (cron, $label). First report now:"
    "$BIN" run
  fi
}

# configure --interval X (#290): změní četnost u nainstalovaného agenta; ostatní konfigurace zůstane
set_conf() {  # $1 = klíč, $2 = hodnota: atomicky, 0600 root (ostatní řádky zůstávají)
  local tmp
  tmp="$(mktemp "$CONF.XXXXXX")"
  grep -v "^$1=" "$CONF" >"$tmp" || true
  printf '%s=%s\n' "$1" "$2" >>"$tmp"
  chmod 0600 "$tmp"; chown root:root "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$CONF"
}

configure_agent() {
  local interval="" containers="" copy="" maxgb="" services="" au="" audelay="" java="" apps="" hardware="" binaries="" hostchecks="" hypervisor=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --services) services=1; shift ;;                # #611
      --no-services) services=0; shift ;;
      --java) java=1; shift ;;                        # #678
      --no-java) java=0; shift ;;
      --apps) apps=1; shift ;;                        # #678 bod 2
      --no-apps) apps=0; shift ;;
      --hardware) hardware=1; shift ;;                # #678 BIOS / firmware
      --no-hardware) hardware=0; shift ;;
      --binaries) binaries=1; shift ;;                # #678 bod 3
      --no-binaries) binaries=0; shift ;;
      --host-checks) hostchecks=1; shift ;;           # #678 bod 6
      --no-host-checks) hostchecks=0; shift ;;
      --hypervisor) hypervisor=1; shift ;;             # #678 bod 7
      --no-hypervisor) hypervisor=0; shift ;;
      --auto-update) au="${2:-}"; shift 2 ;;          # #623: on / off / remote
      --auto-update-delay) audelay="${2:-}"; shift 2 ;;
      --containers-copy) copy=1; shift ;;      # 1.13.2 (#622): dočasná kopie obrazu (image save, syft, trivy)
      --no-containers-copy) copy=0; shift ;;
      --containers-max-gb) maxgb="${2:-}"; shift 2 ;;
      --interval) interval="${2:-}"; shift 2 ;;
      --containers) containers=1; shift ;;
      --containers=all) containers=all; shift ;;  # 1.13.1: i zastavené kontejnery
      --no-containers) containers=0; shift ;;
      *) die "unknown option $1" ;;
    esac
  done
  [ "$(id -u)" = 0 ] || die "configure must run as root (sudo)"
  [ -r "$CONF" ] || die "missing $CONF (run: install first)"
  [ -n "$interval" ] || [ -n "$containers" ] || [ -n "$copy" ] || [ -n "$maxgb" ] || [ -n "$services" ] || [ -n "$au" ] ||
    [ -n "$audelay" ] || [ -n "$java" ] || [ -n "$apps" ] || [ -n "$hardware" ] || [ -n "$binaries" ] || [ -n "$hostchecks" ] || [ -n "$hypervisor" ] || die "nothing to change: use --interval, --containers / --no-containers, --containers-copy / --no-containers-copy, --containers-max-gb, --services / --no-services, --java / --no-java, --apps / --no-apps, --hardware / --no-hardware, --binaries / --no-binaries, --host-checks / --no-host-checks, --hypervisor / --no-hypervisor, --auto-update or --auto-update-delay"
  if [ -n "$hypervisor" ]; then
    set_conf HYPERVISOR "$hypervisor"
    if [ "$hypervisor" = 1 ]; then echo "nightwarden-agent: hypervisor guests on (Proxmox / libvirt config, names and OS only)"
    else echo "nightwarden-agent: hypervisor guests off"; fi
  fi
  if [ -n "$hostchecks" ]; then
    set_conf HOSTCHECKS "$hostchecks"
    if [ "$hostchecks" = 1 ]; then echo "nightwarden-agent: host checks on (CPU mitigations, DKMS modules, package sources; read-only)"
    else echo "nightwarden-agent: host checks off"; fi
  fi
  if [ -n "$binaries" ]; then
    set_conf BINARIES "$binaries"
    if [ "$binaries" = 1 ]; then echo "nightwarden-agent: Go / Rust / .NET / conda components on (read-only, nothing is run)"
    else echo "nightwarden-agent: Go / Rust / .NET / conda components off"; fi
  fi
  if [ -n "$hardware" ]; then
    set_conf HARDWARE "$hardware"
    if [ "$hardware" = 1 ]; then echo "nightwarden-agent: hardware on (vendor, model, BIOS from /sys/class/dmi, no serial numbers)"
    else echo "nightwarden-agent: hardware off"; fi
  fi
  if [ -n "$apps" ]; then
    set_conf APPS "$apps"
    if [ "$apps" = 1 ]; then echo "nightwarden-agent: manually installed applications on (version files under /opt, /srv, /usr/local, /var/www, read-only)"
    else echo "nightwarden-agent: manually installed applications off"; fi
  fi
  if [ -n "$java" ]; then
    set_conf JAVA "$java"
    if [ "$java" = 1 ]; then echo "nightwarden-agent: Java libraries on (pom.properties in .jar / .war / .ear, read-only)"
    else echo "nightwarden-agent: Java libraries off"; fi
  fi
  if [ -n "$services" ]; then
    set_conf SERVICES "$services"
    if [ "$services" = 1 ]; then echo "nightwarden-agent: services on (running services and listening ports, read-only)"
    else echo "nightwarden-agent: services off"; fi
  fi
  if [ -n "$au" ]; then
    case "$au" in on|off|remote) ;; *) die "--auto-update must be on, off or remote" ;; esac
    set_conf AUTO_UPDATE "$au"
    case "$au" in
      on) echo "nightwarden-agent: automatic updates on – only signed releases, $(au_delay) days after release, rolled back if the new version fails its self-test" ;;
      remote) echo "nightwarden-agent: automatic updates on; the server may also turn them off and on again" ;;
      off) echo "nightwarden-agent: automatic updates off" ;;
    esac
  fi
  if [ -n "$audelay" ]; then
    [[ "$audelay" =~ ^([0-9]|1[0-4])$ ]] || die "--auto-update-delay must be 0–14 (days)"
    set_conf AUTO_UPDATE_DELAY "$audelay"
    echo "nightwarden-agent: automatic updates wait $audelay days after a release"
  fi
  [ -n "$interval" ] || [ -n "$containers" ] || [ -n "$copy" ] || [ -n "$maxgb" ] || return 0
  if [ -n "$maxgb" ]; then
    [[ "$maxgb" =~ ^[1-9][0-9]?$ ]] || die "--containers-max-gb must be 1–99"
    set_conf CONTAINERS_MAX_GB "$maxgb"
    echo "nightwarden-agent: images up to $maxgb GB are copied (only with --containers-copy)"
  fi
  if [ -n "$copy" ]; then
    set_conf CONTAINERS_COPY "$copy"
    if [ "$copy" = 1 ]; then
      echo "nightwarden-agent: containers copy on – images that cannot be read directly are copied to a temporary file on disk (image save / syft / trivy) and deleted after reading"
    else echo "nightwarden-agent: containers copy off – images are only read in place"; fi
    [ -n "$containers" ] || [ -n "$interval" ] || return 0
  fi
  if [ -n "$containers" ]; then
    set_conf CONTAINERS "$containers"
    case "$containers" in
      1) echo "nightwarden-agent: containers on (running Docker / Podman containers in the next report)" ;;
      all) echo "nightwarden-agent: containers on, including stopped ones (Docker / Podman, next report)" ;;
      *) echo "nightwarden-agent: containers off" ;;
    esac
    [ -n "$interval" ] || return 0
  fi
  valid_interval "$interval" || die "--interval must be one of: $INTERVALS"
  set_conf INTERVAL "$interval"
  if [ "$(conf MODE 2>/dev/null || true)" = offline ]; then
    RW_DIR="$(conf DIR)" schedule "$interval" norun
  else
    schedule "$interval" norun
  fi
}

# Stáhne agenta ze serveru do $BIN.new (jen https), ověří a atomicky nahradí $BIN. $1 = URL serveru, $2 = CA
# --------------------------------------------------------------------------- automatické aktualizace (#623)
# Jen se zapnutou volbou na stroji (výchozí vypnuto; server ji nikdy nezapne). Nová verze se nainstaluje jen když:
# manifest vydání (agent-release.txt) má platný podpis (ssh-keygen -Y verify, klíče vestavěné v tomto skriptu –
# nová sada klíčů přijde jen s podepsanou verzí), verze je vyšší a ve stejné hlavní řadě, min_from ≤ nainstalovaná,
# od chvíle, kdy stroj verzi poprvé uviděl, uplynulo AUTO_UPDATE_DELAY dní (manifest je bez data – stejné vydání =
# stejný soubor), SHA-256 staženého skriptu = manifest a nový skript projde `selftest`.
# Stará verze zůstane jako $BIN.prev; když nová po výměně selftest neprojde, vrátí se. Kontrola nejvýš 1× za 20 h.
AU_DEFAULT_DELAY=3
AU_NAMESPACE="nightwarden-agent"
AU_IDENTITY="nightwarden-release"
AU_STATE_DIR="${ROOT}/var/lib/nightwarden-agent"
# Veřejné klíče pro podpis vydání (formát allowed_signers: „nightwarden-release namespaces="nightwarden-agent" ssh-ed25519 …“).
# Zatím prázdné – dokud nebude rozhodnuto, kde je soukromý klíč (#623), se nic automaticky nenainstaluje.
AU_SIGNERS_DATA=""

au_mode() { local v=""; [ -r "$CONF" ] && v="$(conf AUTO_UPDATE 2>/dev/null || true)"; case "$v" in on|remote) echo "$v" ;; *) echo off ;; esac; }
au_delay() { local v=""; [ -r "$CONF" ] && v="$(conf AUTO_UPDATE_DELAY 2>/dev/null || true)"; [[ "$v" =~ ^([0-9]|1[0-4])$ ]] && echo "$v" || echo "$AU_DEFAULT_DELAY"; }
au_state() { head -n 1 "$AU_STATE_DIR/auto-update.state" 2>/dev/null | cut -c1-80 || true; }
au_set() {  # $1 výsledek (up_to_date, updated, waiting, no_key, bad_signature, rolled_back…), $2 verze
  mkdir -p "$AU_STATE_DIR" 2>/dev/null || return 0
  printf '%s %s %s\n' "$1" "${2:--}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$AU_STATE_DIR/auto-update.state"
  echo "nightwarden-agent: auto-update: $1${2:+ $2}"
}

au_test_signers() {  # PCVE_AU_SIGNERS jen s testovacím kořenem (ROOT); na stroji vždy prázdné (review #681)
  if [ -n "$ROOT" ] && [ "$ROOT" != / ]; then printf '%s' "${PCVE_AU_SIGNERS:-}"; fi
}

selftest_cmd() {  # nový skript před výměnou i po ní: syntaxe, konfigurace, hlášení se sestaví (bez sítě)
  bash -n "$0" || { echo "nightwarden-agent: selftest: syntax error" >&2; exit 1; }
  [ -r "$CONF" ] || { echo "nightwarden-agent: selftest: cannot read $CONF" >&2; exit 1; }
  payload >/dev/null || { echo "nightwarden-agent: selftest: report cannot be built" >&2; exit 1; }
  echo "nightwarden-agent: selftest ok ($AGENT_VERSION)"
}

auto_update_check() {  # $1 = odpověď serveru na hlášení (smí jen pozastavit)
  local resp="$1" w target ver sha src base m sig signers mver minfrom msha now seen
  [ "$(id -u)" = 0 ] || return 0
  mkdir -p "$AU_STATE_DIR" 2>/dev/null || return 0
  if [ -n "$(find "$AU_STATE_DIR/auto-update.checked" -mmin -1200 2>/dev/null)" ]; then return 0; fi
  touch "$AU_STATE_DIR/auto-update.checked"
  if grep -q '"auto_update_paused": *true' "$resp" 2>/dev/null; then au_set paused; return 0; fi
  command -v ssh-keygen >/dev/null 2>&1 || { au_set no_ssh_keygen; return 0; }
  # PCVE_AU_SIGNERS (soubor s klíči) jen v testech s vlastním kořenem PCVE_ROOT – na stroji (ROOT prázdné) se
  # nikdy nepoužije: náhradní klíč z prostředí by jinak obešel podpis (review #681)
  signers="$(au_test_signers)"
  if [ -z "$signers" ]; then
    [ -n "$AU_SIGNERS_DATA" ] || { au_set no_key; return 0; }
  fi
  target="$(update_target "$(conf URL)" "$(conf KEY)" "$(conf CA)")" || { au_set check_failed; return 0; }
  read -r ver sha src <<<"$target"
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { au_set check_failed; return 0; }
  version_lt "$AGENT_VERSION" "$ver" || { au_set up_to_date "$AGENT_VERSION"; return 0; }
  [ "${ver%%.*}" = "${AGENT_VERSION%%.*}" ] || { au_set major_version "$ver"; return 0; }
  w="$(mktemp -d)"; m="$w/agent-release.txt"; sig="$w/agent-release.txt.sig"
  # manifest a podpis vedle skriptu ve stejném tagu veřejného repa (adresa od serveru, ověřená v update_target)
  [ -n "$src" ] || { rmdir "$w" 2>/dev/null; au_set no_signed_release "$ver"; return 0; }
  base="${src%/linux/nightwarden-agent.sh}"
  if ! curl -fsS --proto =https --proto-redir =https --connect-timeout 20 --max-time 60 --max-filesize 65536 \
         -o "$m" "$base/agent-release.txt" ||
     ! curl -fsS --proto =https --proto-redir =https --connect-timeout 20 --max-time 60 --max-filesize 65536 \
         -o "$sig" "$base/agent-release.txt.sig"; then
    rm -f "$m" "$sig"; rmdir "$w" 2>/dev/null; au_set no_signed_release "$ver"; return 0
  fi
  if [ -z "$signers" ]; then signers="$w/allowed_signers"; printf '%s\n' "$AU_SIGNERS_DATA" >"$signers"; fi
  if ! ssh-keygen -Y verify -f "$signers" -I "$AU_IDENTITY" -n "$AU_NAMESPACE" -s "$sig" <"$m" >/dev/null 2>&1; then
    rm -f "$m" "$sig" "$w/allowed_signers"; rmdir "$w" 2>/dev/null; au_set bad_signature "$ver"; return 0
  fi
  mver="$(sed -n 's/^version \([0-9.]*\)$/\1/p' "$m" | head -n 1)"
  minfrom="$(sed -n 's/^min_from \([0-9.]*\)$/\1/p' "$m" | head -n 1)"
  msha="$(sed -n 's|^sha256 \([0-9a-f]\{64\}\) linux/nightwarden-agent\.sh$|\1|p' "$m" | head -n 1)"
  rm -f "$m" "$sig" "$w/allowed_signers"; rmdir "$w" 2>/dev/null
  # podepsaný manifest je jediný zdroj pravdy (verze i hash od serveru jen ukazují, kterou verzi hledat)
  [ "$mver" = "$ver" ] && [ -n "$msha" ] || { au_set bad_manifest "$ver"; return 0; }
  if [ -n "$minfrom" ] && version_lt "$AGENT_VERSION" "$minfrom"; then au_set needs_manual_update "$ver"; return 0; fi
  now="$(date -u +%s)"
  seen="$(awk -v v="$ver" '$1 == v { print $2; exit }' "$AU_STATE_DIR/auto-update.seen" 2>/dev/null)"
  if ! [[ "$seen" =~ ^[0-9]+$ ]]; then seen="$now"; printf '%s %s\n' "$ver" "$now" >"$AU_STATE_DIR/auto-update.seen"; fi
  if [ $(( now - seen )) -lt $(( $(au_delay) * 86400 )) ]; then au_set waiting "$ver"; return 0; fi
  [ "$(au_state | cut -d' ' -f1-2)" = "rolled_back $ver" ] && { echo "nightwarden-agent: auto-update: $ver failed before, waiting for a newer release"; return 0; }
  download_checked "$base/linux/nightwarden-agent.sh" "" "$msha" "github.com/nightwarden-eu/agent" || { au_set download_failed "$ver"; return 0; }
  if ! PCVE_CONF="$CONF" bash "$BIN.new" selftest >/dev/null 2>&1; then rm -f "$BIN.new"; au_set failed_selftest "$ver"; return 0; fi
  cp -p "$BIN" "$BIN.prev"
  ( install_new "$BIN.new" "" "$ver" ) || { au_set install_failed "$ver"; return 0; }
  if ! PCVE_CONF="$CONF" "$BIN" selftest >/dev/null 2>&1; then
    mv -f "$BIN.prev" "$BIN"; au_set rolled_back "$ver"; return 0
  fi
  au_set updated "$ver"
}

version_lt() {  # $1 < $2 (sort -V)
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]
}

fetch_agent() {  # $1 URL, $2 CA, $3 same = jen stejná verze jako běžící skript (instalace rourou), jinak ne nižší
                 # $4 očekávaný SHA-256 (#210, update --sha256; prázdné = bez kontroly)
  local new="$BIN.new"
  rm -f "$new"
  if ! curl -fsS --proto =https --proto-redir =https ${2:+--cacert "$2"} -o "$new" "${1%/}/agent/nightwarden-agent.sh"; then
    rm -f "$new"; die "cannot download the agent from ${1}"
  fi
  if [ -n "${4:-}" ] && [ "$(sha256sum "$new" | cut -d' ' -f1)" != "$4" ]; then
    rm -f "$new"; die "SHA-256 of the downloaded agent does not match $4; nothing installed"
  fi
  install_new "$new" "${3:-}" ""
}

install_new() {  # $1 stažený soubor ($BIN.new), $2 same = stejná verze jako běžící, $3 ohlášená verze (prázdné = neznámá)
  local new="$1" got
  if ! grep -q 'nightwarden-agent' "$new" || ! bash -n "$new"; then
    rm -f "$new"; die "downloaded file is not a valid agent script"
  fi
  # #125: server smí dát jen tutéž verzi (instalace rourou: nainstaluje se to, co se spustilo), při update ne nižší
  got="$(sed -n 's/^AGENT_VERSION="\([0-9][0-9.]*\)"$/\1/p' "$new" | head -n 1)"
  [ -n "$got" ] || { rm -f "$new"; die "downloaded file is not a valid agent script (no version)"; }
  if [ "${2:-}" = same ] && [ "$got" != "$AGENT_VERSION" ]; then
    rm -f "$new"; die "the server sent a different agent version ($got) than the one running ($AGENT_VERSION); download the script again and run it"
  fi
  if [ -n "${3:-}" ] && [ "$got" != "$3" ]; then
    rm -f "$new"; die "downloaded agent is version $got, the server announced $3; nothing installed"
  fi
  if version_lt "$got" "$AGENT_VERSION"; then
    rm -f "$new"; die "refusing to downgrade the agent from $AGENT_VERSION to $got"
  fi
  chmod 0755 "$new"; chown root:root "$new"
  mv -f "$new" "$BIN"
}

# #383 PR 2 (1.8.0): na co aktualizovat. Server (klíč jen v souboru s hlavičkou) vrátí verzi, SHA-256 a soubor na
# tagu verze ve veřejném repu. Výstup "verze sha url" (url může chybět), nebo "old sha" u staršího serveru bez
# endpointu (hash z jeho /agent/nightwarden-agent.sh.sha256). Hash je vždy, jinak se končí chybou.
update_target() {  # $1 URL, $2 klíč, $3 CA
  local hdr resp code ver sha src rc=0
  hdr="$(mktemp)"; resp="$(mktemp)"
  # 1.8.1 (review #544): úklid i při Ctrl+C / SIGTERM uprostřed dotazu – $hdr obsahuje klíč agenta. Funkce běží
  # v podshellu ($(update_target …)), trap tedy platí jen pro ni; cesty rozbalené hned (jako u send). Signál = konec
  # s chybou, při něm se spustí trap EXIT.
  trap "rm -f '$hdr' '$resp'" EXIT
  trap 'exit 130' INT TERM HUP
  printf 'Authorization: Bearer %s\nUser-Agent: nightwarden-agent/%s\n' "$2" "$AGENT_VERSION" >"$hdr"
  code="$(curl --silent --show-error --proto =https --proto-redir =https --connect-timeout 20 --max-time 60 \
          --header @"$hdr" ${3:+--cacert "$3"} --output "$resp" --write-out '%{http_code}' \
          "${1%/}/api/v1/agent/update")" || rc=$?
  rm -f "$hdr"
  [ "$rc" = 0 ] || { rm -f "$resp"; die "cannot reach ${1} (curl error $rc, e.g. 60 = untrusted certificate: use --ca)"; }
  case "$code" in
    200)
      ver="$(sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p' "$resp" | head -n 1)"
      sha="$(sed -n 's/.*"sha256": *"\([0-9a-f]\{64\}\)".*/\1/p' "$resp" | head -n 1)"
      # jen soubor ve veřejném repu nightwarden-eu/agent; cokoli jiného se ignoruje (pak jen zrcadlo)
      src="$(sed -n 's|.*"url": *"\(https://raw\.githubusercontent\.com/nightwarden-eu/agent/v[0-9][0-9.]*/linux/nightwarden-agent\.sh\)".*|\1|p' "$resp" | head -n 1)"
      rm -f "$resp"
      [ -n "$ver" ] && [ -n "$sha" ] || die "the server sent an invalid update answer; nothing installed"
      echo "$ver $sha $src" ;;
    404)  # starší server (do #383): hash jeho souboru z /agent/nightwarden-agent.sh.sha256
      rm -f "$resp"
      sha="$(curl -fsS --proto =https --proto-redir =https --connect-timeout 20 --max-time 60 ${3:+--cacert "$3"} \
             "${1%/}/agent/nightwarden-agent.sh.sha256" | sed -n 's/^\([0-9a-f]\{64\}\).*/\1/p' | head -n 1)" || true
      [ -n "$sha" ] || die "cannot get the SHA-256 of the agent from ${1}; nothing installed"
      echo "old $sha" ;;
    *) rm -f "$resp"; die "the server refused the update check (HTTP $code); nothing installed" ;;
  esac
}

download_checked() {  # $1 URL souboru, $2 CA (prázdné = systémové), $3 očekávaný SHA-256, $4 popis zdroje -> 0 = $BIN.new
  local new="$BIN.new" got
  rm -f "$new"
  # anonymní GET: žádná hlavička s klíčem; strop velikosti (skript má desítky kB)
  if ! curl -fsS --proto =https --proto-redir =https --connect-timeout 20 --max-time 120 --max-filesize 2000000 \
       ${2:+--cacert "$2"} -o "$new" "$1"; then
    rm -f "$new"; echo "nightwarden-agent: cannot download the agent from $4" >&2; return 1
  fi
  got="$(sha256sum "$new" | cut -d' ' -f1)"
  if [ "$got" != "$3" ]; then
    rm -f "$new"; echo "nightwarden-agent: SHA-256 of the agent from $4 does not match the server ($got); not used" >&2
    return 1
  fi
}

update_agent() {  # 1.1.0: aktualizace jedním příkazem, konfigurace (URL, klíč, CA) zůstává; 1.8.0 (#383): z veřejného repa
  local url ca key sha="" target ver want src
  while [ $# -gt 0 ]; do
    case "$1" in
      # review #212: bez hodnoty / s prázdnou hodnotou chyba (dřív tiše „bez kontroly“, chybějící argument = shift 2)
      --sha256) [ $# -ge 2 ] && [ -n "$2" ] || die "--sha256 needs 64 hexadecimal characters"
                sha="$(printf '%s' "$2" | tr 'A-F' 'a-f')"; shift 2 ;;
      *) die "unknown option $1" ;;
    esac
  done
  case "$sha" in "") ;; *[!0-9a-f]*) die "--sha256 needs 64 hexadecimal characters" ;; *) [ ${#sha} = 64 ] || die "--sha256 needs 64 hexadecimal characters" ;; esac
  [ "$(id -u)" = 0 ] || die "update must run as root (sudo)"
  [ "$(conf MODE)" != offline ] || die "offline install: copy the new script to the machine and run install --offline again"
  url="$(conf URL)"; ca="$(conf CA)"; key="$(conf KEY)"
  case "$url" in https://*) ;; *) die "URL must start with https://";; esac
  [ -n "$key" ] || die "KEY is empty in $CONF"
  target="$(update_target "$url" "$key" "$ca")" || exit 1
  set -- $target
  ver="$1"; want="$2"; src="${3:-}"
  [ "$ver" = old ] && ver=""
  if [ -n "$sha" ] && [ "$sha" != "$want" ]; then
    die "--sha256 does not match the SHA-256 announced by the server ($want); nothing installed"
  fi
  if [ -n "$ver" ] && ! version_lt "$AGENT_VERSION" "$ver"; then
    echo "nightwarden-agent: up to date ($AGENT_VERSION)"
    return 0
  fi
  # 1) veřejné repo (anonymně, systémové CA), 2) zrcadlo = vlastní server; obojí s hashem od serveru
  if [ -n "$src" ] && download_checked "$src" "" "$want" "github.com/nightwarden-eu/agent"; then
    :
  elif download_checked "${url%/}/agent/nightwarden-agent.sh" "$ca" "$want" "$url"; then
    [ -z "$src" ] || echo "nightwarden-agent: used the mirror on ${url%/}" >&2
  else
    die "update failed, the installed agent ($AGENT_VERSION) stays and keeps reporting"
  fi
  install_new "$BIN.new" "" "$ver"
  echo "nightwarden-agent: updated to $("$BIN" version); sending a report now"
  [ "$(conf SERVICES 2>/dev/null || true)" = 0 ] || echo "nightwarden-agent: reports running services and listening ports (read-only); disable: sudo nightwarden-agent configure --no-services"
  "$BIN" run
}

remove_legacy() {  # agent nainstalovaný pod starým názvem project-cve-agent
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now $LEGACY.timer >/dev/null 2>&1 || true
    rm -f "$ROOT/etc/systemd/system/$LEGACY.service" "$ROOT/etc/systemd/system/$LEGACY.timer"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "$ROOT/etc/cron.d/$LEGACY" "$ROOT/etc/$LEGACY.conf" "$ROOT/usr/local/sbin/$LEGACY"
}

uninstall_agent() {
  [ "$(id -u)" = 0 ] || die "uninstall must run as root (sudo)"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now $UNIT.timer >/dev/null 2>&1 || true
    rm -f "$ROOT/etc/systemd/system/$UNIT.service" "$ROOT/etc/systemd/system/$UNIT.timer"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "$ROOT/etc/cron.d/$UNIT" "$CONF" "$BIN" "$BIN.prev" "$BIN.new"
  remove_legacy
  echo "nightwarden-agent: removed. The asset stays in NightWarden (delete it there if you want)."
}

case "${1:-}" in
  run) shift; run_cmd "$@" ;;
  payload) if [ "${2:-}" = --containers ]; then containers_payload; else payload; fi ;;
  install) shift; install_agent "$@" ;;
  configure) shift; configure_agent "$@" ;;
  update) shift; update_agent "$@" ;;
  uninstall) uninstall_agent ;;
  version) echo "$AGENT_VERSION" ;;
  selftest) selftest_cmd ;;
  *) sed -n '2,/^# Závislosti/p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
