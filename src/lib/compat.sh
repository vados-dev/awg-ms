# Common vars
#set -e -o pipefail
#shopt -s extglob
#export LC_ALL=C

#-> Colors:
_c() { [ $# == 0 ] && printf "\e[0m" || printf "$1" | sed 's/\(.\)/\1;/g;s/\([SDIUFNHT]\)/2\1/g;s/\([KRGYBMCW]\)/3\1/g;s/\([krgybmcw]\)/4\1/g;y/SDIUFNHTsdiufnhtKRGYBMCWkrgybmcw/12345789123457890123456701234567/;s/^\(.*\);$/\\e[\1m/g'; }
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then cecho() { printf "$(_c "$1")%b\033[0m\n" "$2"; }; ok_color() { cecho Gs "$*"; }; err_color() { cecho Rs "$*"; }; else cecho() { printf '%b\n' "$2"; }; ok_color() { echo "$*"; }; err_color() { echo "$*"; }; fi
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then cprintf() { printf "$(_c "$1")%b" "$2"; }; else cprintf() { printf '%b' "$2"; }; fi

#-> Dynamic vars:
SELF="$(readlink -f "${BASH_SOURCE[0]}")"
SELF_DIR="$(dirname "${SELF}")"
#PARENT_DIR="$(dirname "${SELF_DIR}")"

ME_SELF="${SELF##*/}"
ME_CLEAN="${ME_SELF%.*}"

me_name="${0##*/}"
ARGS=( "$@" )

#-> Static vars:
PROGRAM="compat.sh"

DTSTAMP="$(date +'%Y%m%d%H%M')"
mod_tmp_ver="3.1-${DTSTAMP}"
mod_branch="master"

# State
ACTION=""
KERNEL="$(uname -r)"
KERNEL_VERSION="$(uname -r)"
MOD_BRANCH="${mod_branch}"
LOCAL_BUILD=0
NONINTERACTIVE=0
#-> Переопределение бинарника awg (да любого другого).
awg="${AWG_IF:-awg31}"
#awg() { [ -f "$(which $awg)" ] >&2 || die "$awg not found"; $awg "$@"; }
awg_quick="${awg}-quick"
firewall="firewalld"

# Common functions
#LINE='━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
#hdr() { cecho sB ${LINE}; cecho sW "  $*"; cecho sB ${LINE}; }
#ok_box() { cecho sG ${LINE}; cecho sW "  $*"; cecho sG ${LINE}; }
#answer_box() { cecho sY " ⚡ $*"; }
#cmd() { cecho sY "[✨]#: $(printf '%q ' "$@")" >&2; }
#ok() { local rc="$?" m="${1:-}"; [ -z "$m" ] && m="rc=${rc}"; [ "$rc" -eq 0 ] && ok_color " √ $m" || err_color " ✘ $m"; return "$rc"; }
#log()  { cecho sB " 📋 INFO: [$me_name] - $*."; }
#warn() { cprintf sY " ⚡ WARN:" >&2; cprintf sW " [$me_name] - $*." >&2; printf '\n' >&2; }
#err()  { cprintf R  " ⚫ ERROR:" >&2; cprintf sW " [$me_name] - $*!" >&2; printf '\n' >&2; }
#die()  { cprintf sR " ❌ CRITICAL: [$me_name] - $*!" >&2; printf '\n' >&2; exit 1; }
#prompt_yn() { local d="${2,,}"; [ "$d" = "y" ] && cprintf sW "$1 [Y/n]: " || cprintf sW "$1 [y/N]: "; }

[ "$(id -u)" -eq 0 ] || die "Запускайте от root."

os_type="";

#awg() { cmd ${awg}; }
#awg_quick() { cmd ${awg_quick}; }

os_supported() {
    # shellcheck disable=SC1091
    [[ -r /etc/os-release ]] && source "/etc/os-release"; OS_ID="$ID"; OS_VER="$VERSION_ID" || { echo "Нет /etc/os-release!"; true; }
    version_ge() {
        local a="$1" b="$2"
        [[ "$a" == "$b" ]] && return 0
        local -a pa pb; IFS='.' read -ra pa <<<"$a"; IFS='.' read -ra pb <<<"$b"
        local i
        for ((i = 0; i < ${#pb[@]}; i++)); do
            local x="${pa[i]:-0}" y="${pb[i]:-0}"
            ((10#${x:-0} > 10#${y:-0})) && return 0
            ((10#${x:-0} < 10#${y:-0})) && return 1
        done
        return 0
    }
    case "$OS_ID" in
        "ubuntu") version_ge "$OS_VER" "22.04" && os_type="deb"  || die "Ubuntu ${OS_VER}: проверялось на 24.04+!" ;;
        "debian") version_ge "$OS_VER" "12"    && os_type="deb"  || die "Debian ${OS_VER}: проверялось на 12+!" ;;
        "almalinux") version_ge "$OS_VER" "9"  && os_type="rhel" || die "Almalinux ${OS_VER}: проверялось на 9+!" ;;
        "rocky") version_ge "$OS_VER" "9"      && os_type="rhel" || die "Rocky ${OS_VER}: проверялось на 9+!" ;;
        "centos") version_ge "$OS_VER" "9"     && os_type="rhel" || die "CentOS ${OS_VER}: проверялось на 9+!" ;;
        *) die "ОС '${OS_VER}' не проверялась; ожидается Ubuntu 24.04+ / Debian 12+ / Almalinux 9+ / Rocky 9+ / Centos 9+." ;;
    esac
    log "ОС: ${OS_ID} ${OS_VER}, Тип ОС: ${os_type}"
    if [[ "$os_type" == "rhel" ]]; then
        SRC_DIR="/usr/src"
        BASE_PKGS="amneziawg-dkms gcc make git tar gzip which curl pkg-config python3 python3-venv python3-pip golang-go"
        #setup_tmp="${SELF_DIR}/${mod_repo}-${mod_tmp_ver}"
    else
        SRC_DIR="${SRC_DIR:-/usr/local/src}"
        BASE_PKGS="dkms make curl ca-certificates iproute2 iptables python3 python3-venv python3-pip golang-go"
    fi
}
readonly -f os_supported
export -f os_supported

_postup_lines() {
    local net="$1" dev="$2"
    echo "PostUp =" 2>/dev/null || true
    echo "PostDown =" 2>/dev/null || true
}
readonly -f _postup_lines
export -f _postup_lines

write_client_conf() {
  local f="$1" priv="$2" addr="$3" psk="$4" dns="$5" mtu="$6" ep="${7:-}" srv_pub
  srv_pub=$(conf_iface_get PrivateKey | awg pubkey) || return 1
  {
    echo "[Interface]"
    echo "PrivateKey = $priv"
    echo "Address = $addr"
    echo "DNS = $dns"
    echo "MTU = $mtu"
    server_params
    i_lines_block
    echo ""
    echo "[Peer]"
    echo "PublicKey = $srv_pub"
    echo "PresharedKey = $psk"
    echo "Endpoint = ${ep:-$(entry_direct)}"
    echo "AllowedIPs = 0.0.0.0/0"
    echo "PersistentKeepalive = $(keepalive_for "$(server_proto)")"
  } | write_file "$f" 600
}
readonly -f write_client_conf
export -f write_client_conf

components_deps() {
    if [[ "$os_type" == "deb" ]]; then
      need_cmds git:git make:build-essential gcc:build-essential dkms:dkms pkg-config:pkg-config \
        || return 1
      dpkg -s libmnl-dev &>/dev/null || apt_install libmnl-dev >/dev/null 2>&1 || { err "Не ставится libmnl-dev"; return 1; }
    else
      dnf_install libmnl-devel
    fi
}
readonly -f components_deps
export -f components_deps

server_start_new() {
  awg-quick down "$SERVER_CONF" &>/dev/null || ip link del "$AWG_IF" &>/dev/null || true
  awg_up_diag || return 1
  if [[ "$firewall" == "firewalld" ]]; then
    warn "Не забудьте открыть порт $S_PORT/udp в firewalld!"
  else
    ufw_open "$S_PORT/udp" AmneziaWG
    ufw_forward_accept
  fi
  setup_autostart
  expire_install
  web_vpn_changed
  log_info "сервер создан: AWG $S_PROTO, профиль $S_PROFILE, порт $S_PORT"
}
readonly -f server_start_new
export -f server_start_new

conf_uplink() {
  [[ -f "$SERVER_CONF" ]] || return 1
#  sed -nE 's/^PostUp *=.*POSTROUTING -s [^ ]+ -o ([^ ]+) -j MASQUERADE.*/\1/p' "$SERVER_CONF" | head -1 | grep .
}
readonly -f conf_uplink
export -f conf_uplink

proto_why() {  # версия
  local key=HeaderProtectionKey fam
  [[ "$1" == 3.1 ]] && key=RandomTrailers
  command -v ${awg} &>/dev/null || { echo components; return 0; }
  grep -qa "$key" "$(command -v ${awg})" || { echo tools; return 0; }
  fam=$(tag_family "$(mod_tag)")
  if [[ -n "$fam" ]] && [[ "$fam" == 2.0 || ( "$1" == 3.1 && "$fam" == 3.0 ) ]]; then echo module; return 0; fi
  echo check
}
readonly -f proto_why
export -f proto_why

# /etc/profile.d/custom-compat.sh[scriptname-compat.sh] — оверлей apt → pm для dnf-систем.
# Подключается через BASH_ENV=/etc/profile.d/custom-compat.sh (см. /etc/environment).

PM_REAL=${PM_REAL:-/usr/local/bin/pm}

_pm() { PM_COMPAT_ACTIVE=1 "$PM_REAL" "$@"; }

apt-get() {
    # защита от рекурсии: если вызов пришёл изнутри pm — уходим в настоящий бинарник
    if [ -n "${PM_COMPAT_ACTIVE:-}" ]; then
        [ -x /usr/bin/apt-get ] && /usr/bin/apt-get "$@"
        return $?
    fi

    local cmd="$1"; shift
    local -a rest=()
    local a
    # apt-флаги снимаем: pm уже сам вызывает бэкенд с -y
    while [ $# -gt 0 ]; do
        case "$1" in
            -y|--yes|-q|-qq|-f|--allow-unauthenticated|--no-install-recommends) ;;
            *) rest+=("$1") ;;
        esac
        shift
    done

    case "$cmd" in
        update)                    _pm update ;;
        upgrade)                   _pm upgrade ;;
        dist-upgrade|full-upgrade) _pm full-upgrade ;;
        install)
            local -a good=(); local failed=0
            for a in "${rest[@]}"; do
                case "$a" in
                    *.deb)
                        printf 'pm-compat: %s — .deb на dnf-системе не поставить\n' "$a" >&2
                        failed=1 ;;
                    *) good+=("$a") ;;
                esac
            done
            if [ ${#good[@]} -gt 0 ]; then
                _pm install "${good[@]}" || return 1
            fi
            return $failed ;;
        reinstall)   [ ${#rest[@]} -gt 0 ] && _pm reinstall "${rest[@]}" ;;
        remove|purge)
            if [ ${#rest[@]} -gt 0 ]; then _pm remove "${rest[@]}"; else _pm autoremove; fi ;;
        autoremove)  _pm autoremove ;;
        clean|autoclean) _pm clean ;;
        search)      _pm search "${rest[@]}" ;;
        show|policy|depends) _pm show "${rest[@]}" ;;
        list)
            case "${rest[0]}" in
                --installed)  _pm list installed ;;
                --upgradable) _pm list upgradable ;;
                *)            _pm list all ;;
            esac ;;
        *)
            # непереводимое не валим чужой скрипт: предупреждаем и пропускаем.
            # Хочется жёсткого поведения — экспортируй PM_COMPAT_STRICT=1.
            printf 'pm-compat: apt-get %s %s — перевода нет, пропускаю\n' "$cmd" "${rest[*]}" >&2
            if [ -n "${PM_COMPAT_STRICT:-}" ]; then return 127; else return 0; fi ;;
    esac
}

apt() { apt-get "$@"; }

export -f apt-get apt

check_dnf_updates() { ! dnf check-update -y > /dev/null 2>&1 && err "dnf обновления не проверены!" || log "dnf обновления проверены."; }

dnf_install() {
    local packages=("$@")
    local to_install=()
    local dnf_pkg
    log "Список пакетов: ${packages[*]}"
    for dnf_pkg in "${packages[@]}"; do
      dnf list installed -q "$dnf_pkg" 2>/dev/null | grep -q "Installed Packages" || to_install+=("$dnf_pkg")
    done
        [ ${#to_install[@]} -eq 0 ] && { log "Все пакеты установлены."; return 0; }
        log "Установка: ${to_install[*]}..."
        dnf install -q -y ${to_install[*]} || return 1
        log "Установка завершена."
}

install_dnf_repos() {
    log "Проверка dnf обновлений..."
    check_dnf_updates > /dev/null 2>&1 || warn "check_dnf_updates не завершилась корректно: $?"
    log "Настройка dnf репозиториев..."
    dnf_install dnf-plugins-core || err "Ошибка установки dnf-plugins-core!"
    do_enable() { out=$(dnf config-manager --enable $1) > /dev/null 2>&1 || err "$1 не включилась ${out}!"; }
    is_enabled() { dnf -q repoinfo "$1" 2>/dev/null | grep -qi 'status[[:space:]]*:[[:space:]]*enabled'; }
    is_copr() { dnf -q repolist --enabled | grep -qi "copr.*$1"; }
    is_enabled crb > /dev/null 2>&1 || do_enable crb
    is_enabled epel > /dev/null 2>&1 || { dnf install -y epel-release; do_enable epel; }
    is_copr "tigro/amneziawg" > /dev/null 2>&1 || { dnf copr enable -y tigro/amneziawg centos-stream-${OS_VER}-$(arch); } 
    ret=$(dnf clean all && dnf makecache) > /dev/null 2>&1 || err "Ошибка 'dnf clean all && dnf makecache': ${ret}"
    log "Настройка dnf репозиториев закончена."
}

rhel_install_deps() {
    local pkgs=("$@")
    log "Проверка и установка зависимостей"
    install_dnf_repos > /dev/null 2>&1 || die "Ошибка настройки dnf репозиториев!"
    log "Установка зависимостей: ${pkgs[*]}"
    dnf_install "${pkgs[@]}" > /dev/null 2>&1 && log "Зависимости установлены" || die "Зависимости не установлены!"
}

rhel_remove_deps() {
    dnf remove -y dkms || {
        err "Не удалось удалить dkms."
        return 1
    }
    log "Зависимости удалены."
}

rhel_start_setup() {
    local mod_ver src_dir
    if ! command -v make >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1 \
    || ! dnf list installed "amneziawg-dkms" 2>/dev/null | grep -q "Installed Packages"; then
        install_deps "$BASE_PKGS"
    fi
    if [ "$LOCAL_BUILD" -eq 1 ]; then
        src_dir="${repo_root}/src"
        [ -d "$src_dir" ] || die "Каталог src не найден в ${repo_root}."
        log "Сборка локального дерева: $src_dir"
    else
        rm -rf "$setup_tmp"
        git clone --branch "$MOD_BRANCH" "$MOD_REPO" "$setup_tmp" || return 1
        src_dir="${setup_tmp}/src"
    fi
    
    cd ${src_dir}
    ! make print-version > /dev/null 2>&1 && mod_ver="$(cat version.h | grep "define WIREGUARD_VERSION" | awk -F'[/" ]+' '{print $3}')" \
    || mod_ver="$(make print-version)"

    sudo make dkms-install && \
    sudo dkms install -m amneziawg -v ${mod_ver}
    add_awg_to_modules
    log "Установлен amneziawg $mod_ver."
}

rhel_start_remove() {
    local ver

    confirm "Удалить регистрацию DKMS amneziawg?" || return 1

    ver="$(dkms status -m amneziawg 2>/dev/null | awk -F'[/, ]+' '{print $2}' | head -n1)"
    if [ -n "$ver" ]; then
        dkms remove "amneziawg/${ver}" --all || return 1
        log "Удалена регистрация DKMS amneziawg/${ver}."
    else
        warn "Регистрация DKMS amneziawg не найдена."
    fi

    del_awg_from_modules || return 1
    del_wg_from_modules || return 1
}

rhel_load_module() {
    local out
    if ! out="$(modprobe amneziawg 2>&1)"; then
        err "Модуль не загрузился: $out"
        return 1
    fi
    return 0
}

rhel_check_module() {
    if ! lsmod | grep -q -w amneziawg; then
        log "Модуль не загружен, загружаю."
        load_module || return 1
        log "Модуль загружен."
        add_awg_to_modules || return 1
    else
        log "Модуль amneziawg загружен."
    fi
    log "Информация о модуле:"
    modinfo amneziawg | grep -E "filename|version|vermagic|srcversion" || true
}
