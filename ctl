#!/bin/sh
set -eu
umask 077
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' 'Usage: sh ctl COMMAND [ARG]' \
        '  setup     Prompt for initial settings, build and start.' \
        '  generate  Prepare private credentials and client files without Docker.' \
        '  validate  Build image, validate Compose and Caddy; do not start services.' \
        '  up        Build, validate and start configured services.' \
        '  down      Stop this project; preserve certificates and credentials.' \
        '  backup FILE  Encrypt a stopped controller and read the passphrase from stdin.' \
        '  restore FILE DIRECTORY  Restore an encrypted backup into a new directory.' \
        '  renewal-alert-test  Send a test through the configured renewal alert channels.' \
        '  topology  Print configured exit, relay and ingress mode.' \
        '  route create|edit ID LABEL HOP...  Save a named relay path.' \
        '  route create-to ID LABEL NODE HOP...  Save a relay path to a managed exit.' \
        '  route remove ID    Remove a named relay route from profiles.' \
        '  node list                                 Read nodes and routes from the local controller.' \
        '  node review HOP EXIT [TRANSIT_PORT]        Preview reconnect and print its revision.' \
        '  node apply HOP EXIT TRANSIT_PORT REVISION   Apply the reviewed plan (0 keeps the configured ports).' \
        '  node replace-key HOP EXIT PORT REVISION ROUTE  Issue a replacement for an inactive entry.' \
        '  node prepare-identity HOP EXIT PORT REVISION ROUTE  Stage a target identity on a managed relay.' \
        '  node register-relay ID ROUTE UPSTREAM     Register an enrolled entry for policy sync.' \
        '  node upstream ID EXPECTED UPSTREAM        Publish a relay upstream if its previous value matches.' \
        '  route rename ID LABEL             Change only a profile name.' \
        '  route exit ID LABEL NODE HOST LOGINS  Attach a registered exit as a direct route.' \
        '  route node-label ID LABEL [CODE]  Edit a topology node and its optional short ID.' \
        '  client    Regenerate private client files; print their paths only.' \
        '  check     Check the public HTTPS site; not an authenticated tunnel test.' \
        '  user add NAME     Create a user and private client exports.' \
        '  user rename NAME NEW_NAME  Rename a user, preserving credentials.' \
        '  user password-rotate NAME  Replace a proxy password without restarting.' \
        '  user enable|disable NAME  Change whether a user can connect.' \
        '  user details      Print relay availability and account status without credentials.' \
        '  user remove NAME  Revoke a user; at least one user must remain.' \
        '  user routes NAME [--all|ROUTE...]  Show or change allowed routes.' \
        '  user link NAME    Print all profiles, or select a route with user link NAME ROUTE.' \
        '  user subscription NAME         Create or show the private subscription URL.' \
        '  user subscription-rotate NAME  Replace its URL.' \
        '  user subscription-revoke NAME  Disable its URL.' \
        '  user list | users List user names without credentials.'
}
action=${1:-help}
user_action=
user_name=
profile_route=
new_name=
case "$action" in
    user)
        user_action=${2:-list}
        case "$user_action" in
            list) [ "$#" -le 2 ] || die 'Usage: sh ctl user list' ;;
            details) [ "$#" -le 2 ] || { [ "$#" -eq 3 ] && [ "$3" = --routes ]; } || die 'Usage: sh ctl user details [--routes]' ;;
            routes)
                [ "$#" -ge 3 ] || die 'Usage: sh ctl user routes NAME [--all|ROUTE...]'
                user_name=$3
                shift 3
                selected_routes=
                if [ "$#" -eq 1 ] && [ "$1" = --all ]; then
                    selected_routes=--all
                else
                    for id do
                        printf '%s\n' "$id" | grep -Eq '^[a-z][a-z0-9-]{0,31}$' || die 'Invalid route ID'
                        selected_routes=${selected_routes:+$selected_routes }$id
                    done
                fi
                [ "${#selected_routes}" -le 4096 ] || die 'Too many route IDs'
                ;;
            add|remove|enable|disable|password-rotate|subscription|subscription-rotate|subscription-revoke|available-routes)
                [ "$#" -eq 3 ] || die "Usage: sh ctl user $user_action NAME"
                user_name=$3
                ;;
            link)
                [ "$#" -eq 3 ] || [ "$#" -eq 4 ] || die 'Usage: sh ctl user link NAME [ROUTE]'
                user_name=$3
                profile_route=${4:-}
                ;;
            rename)
                [ "$#" -eq 4 ] || die 'Usage: sh ctl user rename NAME NEW_NAME'
                user_name=$3
                new_name=$4
                ;;
            *) die 'User commands: add, remove, rename, enable, disable, password-rotate, link, list, details, subscription, subscription-rotate, subscription-revoke' ;;
        esac
        ;;
    users) [ "$#" -eq 1 ] || die 'Usage: sh ctl users'; user_action=list ;;
    setup|generate|validate|up|down|status|logs|client|check|topology|renewal-alert-test)
        [ "$#" -le 1 ] || die 'Expected one command'
        ;;
    backup) [ "$#" -eq 2 ] || die 'Usage: sh ctl backup FILE' ;;
    restore) [ "$#" -eq 3 ] || die 'Usage: sh ctl restore FILE DIRECTORY' ;;
    route)
        case "${2:-}" in
            create|edit) [ "$#" -ge 5 ] || die 'Usage: sh ctl route create|edit ID LABEL HOP...' ;;
            replace-protocols) [ "${CTL_VERIFIED_PROTOCOL_ROUTE:-}" = 1 ] && [ "$#" -ge 13 ] || die 'Use Setup to verify replacement paths' ;;
            adopt-master) [ "${CTL_VERIFIED_PROTOCOL_ROUTE:-}" = 1 ] && [ "$#" -eq 12 ] || die 'Use Setup to verify adoption of the master exit' ;;
            enable-protocols) [ "${CTL_VERIFIED_PROTOCOL_ROUTE:-}" = 1 ] && [ "$#" -eq 9 ] || die 'Use Setup to verify direct protocol routes' ;;
            create-to-protocols) [ "${CTL_VERIFIED_PROTOCOL_ROUTE:-}" = 1 ] && [ "$#" -ge 11 ] || die 'Use Setup to prepare and verify protocol routes' ;;
            create-to) [ "$#" -ge 6 ] || die 'Usage: sh ctl route create-to ID LABEL NODE HOP...' ;;
            commit-reconnect|plan-reconnect) [ "$#" -eq 6 ] || die 'Invalid reconnect operation' ;;
            remove) [ "$#" -eq 3 ] || die 'Usage: sh ctl route remove ID' ;;
            rename) [ "$#" -eq 4 ] || die 'Usage: sh ctl route rename ID LABEL' ;;
            node-label) [ "$#" -eq 4 ] || [ "$#" -eq 5 ] || die 'Usage: sh ctl route node-label ID LABEL [CODE]' ;;
            exit) [ "$#" -eq 7 ] || die 'Usage: sh ctl route exit ID LABEL NODE HOST LOGINS' ;;
            *) die 'Route commands: create, edit, rename' ;;
        esac
        ;;
    node)
        case "${2:-}" in
            list) [ "$#" -eq 2 ] || die 'Usage: sh ctl node list' ;;
            review) [ "$#" -eq 4 ] || [ "$#" -eq 5 ] || die 'Usage: sh ctl node review HOP EXIT [TRANSIT_PORT]' ;;
            apply) [ "$#" -eq 6 ] || die 'Usage: sh ctl node apply HOP EXIT TRANSIT_PORT REVISION' ;;
            replace-key) [ "$#" -eq 7 ] || die 'Usage: sh ctl node replace-key HOP EXIT PORT REVISION ROUTE' ;;
            prepare-identity) [ "$#" -eq 7 ] || die 'Usage: sh ctl node prepare-identity HOP EXIT PORT REVISION ROUTE' ;;
            register-relay) [ "$#" -eq 5 ] || die 'Usage: sh ctl node register-relay ID ROUTE UPSTREAM' ;;
            upstream) [ "$#" -eq 5 ] || die 'Usage: sh ctl node upstream ID EXPECTED UPSTREAM' ;;
            *) die 'Node commands: list, review, apply, register-relay, upstream' ;;
        esac
        ;;
    subscription-feed) [ "$#" -eq 1 ] || die 'Expected no arguments' ;;
    help|-h|--help) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
esac

load_env() {
    [ -f .env ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line=$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        case "$line" in ''|'#'*) continue ;; esac
        case "$line" in *=*) ;; *) die '.env requires KEY=value lines' ;; esac
        key=${line%%=*}; value=${line#*=}
        case "$key" in
            NAIVE_DOMAIN|ACME_EMAIL|TRAEFIK_MODE|PROXY_NETWORK|HTTP_ENTRYPOINT|HTTPS_ENTRYPOINT|TRAEFIK_IMAGE|TZ|RELAY_ADDRESS|ROUTE_ACCESS|STACK_UID|STACK_GID|STACK_PANEL|STACK_ENROLLMENT|ENROLLMENT_BIND|ENROLLMENT_PORT|ENROLLMENT_URL|ENROLLMENT_GATEWAY|ENROLLMENT_GATEWAY_NAME|ENROLLMENT_IMAGE|ENROLLMENT_IMAGE_ARCHIVE|ENROLLMENT_IMAGE_SHA256) ;;
            *) die "Unknown .env setting: $key" ;;
        esac
        # Deliberately no sourcing, expansion, quoted strings or inline comments.
        export "$key=$value"
    done < .env
}

defaults() {
    : "${NAIVE_DOMAIN:=}" "${ACME_EMAIL:=}" "${TRAEFIK_MODE:=bundled}"
    : "${PROXY_NETWORK:=proxy}" "${HTTP_ENTRYPOINT:=http}" "${HTTPS_ENTRYPOINT:=https}"
    : "${TRAEFIK_IMAGE:=traefik:v3.7.17}" "${TZ:=Europe/Moscow}" "${RELAY_ADDRESS:=}" "${ROUTE_ACCESS:=off}"
}

validate_settings() {
    [ "${#NAIVE_DOMAIN}" -le 253 ] || die 'Hostname is too long'
    printf '%s\n' "$NAIVE_DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' ||
        die 'NAIVE_DOMAIN must be a lowercase public DNS hostname'
    printf '%s\n' "$ACME_EMAIL" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$' ||
        die 'Set a valid ACME_EMAIL'
    case "$TRAEFIK_MODE" in bundled|external) ;; *) die 'TRAEFIK_MODE must be bundled or external' ;; esac
    for identifier in "$PROXY_NETWORK" "$HTTP_ENTRYPOINT" "$HTTPS_ENTRYPOINT"; do
        printf '%s\n' "$identifier" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' || die 'Invalid network or entrypoint name'
    done
    [ "$HTTP_ENTRYPOINT" != "$HTTPS_ENTRYPOINT" ] || die 'HTTP and HTTPS entrypoints must differ'
    if [ "$TRAEFIK_MODE" = bundled ]; then
        [ "$HTTP_ENTRYPOINT:$HTTPS_ENTRYPOINT" = http:https ] || die 'Bundled Traefik uses http and https entrypoints'
    fi
    printf '%s\n' "$TRAEFIK_IMAGE" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$' || die 'Invalid TRAEFIK_IMAGE'
    printf '%s\n' "$TZ" | grep -Eq '^[A-Za-z0-9_+/-]+$' || die 'Invalid TZ'
    if [ -n "$RELAY_ADDRESS" ]; then
        printf '%s\n' "$RELAY_ADDRESS" | awk -F. 'NF != 4 {exit 1} {for (i=1; i<=4; i++) if ($i !~ /^[0-9]+$/ || length($i)>3 || $i>255 || (length($i)>1 && $i ~ /^0/)) exit 1}' ||
            die 'RELAY_ADDRESS must be an IPv4 address'
    fi
    case "$ROUTE_ACCESS" in on|off) ;; *) die 'ROUTE_ACCESS must be on or off' ;; esac
    case "${STACK_PANEL:-off}:${STACK_ENROLLMENT:-off}" in
        off:off|on:off|on:on) ;;
        *) die 'STACK_PANEL and STACK_ENROLLMENT must be on or off; enrollment requires the panel' ;;
    esac
    export NAIVE_DOMAIN ACME_EMAIL TRAEFIK_MODE PROXY_NETWORK HTTP_ENTRYPOINT HTTPS_ENTRYPOINT TRAEFIK_IMAGE TZ RELAY_ADDRESS ROUTE_ACCESS
}

configure() {
    if [ ! -f .env ]; then
        if [ -z "$NAIVE_DOMAIN" ]; then
            printf 'Public hostname (for example notes.example.com): '
            IFS= read -r NAIVE_DOMAIN || die 'Set NAIVE_DOMAIN for unattended setup'
        fi
        if [ -z "$ACME_EMAIL" ]; then
            printf 'Certificate contact email: '
            IFS= read -r ACME_EMAIL || die 'Set ACME_EMAIL for unattended setup'
        fi
        validate_settings
        config_tmp=$(mktemp "$ROOT/.env.XXXXXX")
        {
            printf 'NAIVE_DOMAIN=%s\nACME_EMAIL=%s\nTRAEFIK_MODE=%s\n' "$NAIVE_DOMAIN" "$ACME_EMAIL" "$TRAEFIK_MODE"
            printf 'PROXY_NETWORK=%s\nHTTP_ENTRYPOINT=%s\nHTTPS_ENTRYPOINT=%s\n' "$PROXY_NETWORK" "$HTTP_ENTRYPOINT" "$HTTPS_ENTRYPOINT"
            printf 'TRAEFIK_IMAGE=%s\nTZ=%s\n' "$TRAEFIK_IMAGE" "$TZ"
            printf 'RELAY_ADDRESS=%s\n' "$RELAY_ADDRESS"
        } > "$config_tmp"
        mv "$config_tmp" .env
    fi
}

docker_required() {
    command -v docker >/dev/null 2>&1 || die 'Install Docker Engine and Compose v2 first; see docs/running.md'
    docker compose version >/dev/null 2>&1 || die 'Docker Compose v2 is required'
    docker info >/dev/null 2>&1 || die 'Docker daemon is unavailable or your user cannot access it'
}

compose() {
    if [ "$TRAEFIK_MODE" = bundled ]; then set -- --profile bundled "$@"; fi
    if [ "${STACK_PANEL:-off}" = on ]; then set -- --profile panel "$@"; fi
    # Prepend layers so local overrides apply after the enrollment defaults.
    if [ -f "$ROOT/compose.override.yaml" ]; then
        set -- -f "$ROOT/compose.override.yaml" "$@"
    fi
    if [ "${STACK_ENROLLMENT:-off}" = on ]; then
        set -- -f "$ROOT/deploy/exit/enrollment.compose.yaml" --profile enrollment "$@"
    fi
    docker compose --project-directory "$ROOT" --env-file "$ROOT/.env" -p "${STACK_PROJECT:-naive-proxy-stack}" \
        -f "$ROOT/compose.yaml" "$@"
}

prepare_network() {
    if ! docker network inspect "$PROXY_NETWORK" >/dev/null 2>&1; then
        [ "$TRAEFIK_MODE" = bundled ] || die 'External proxy network does not exist; set PROXY_NETWORK to the existing network'
        docker network create "$PROXY_NETWORK" >/dev/null
    fi
}

validate_caddy() {
    # No published ports and no certificate issuance during configuration validation.
    compose run --rm --no-deps naive caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
}

# Locate the Go command shipped with the panel, or compile the checkout once.
oremctl() {
    if [ -n "${OREM_CTL_BIN:-}" ]; then "$OREM_CTL_BIN" "$@"; return; fi
    if [ ! -f "$ROOT/apps/go.mod" ]; then
        command -v oremctl >/dev/null 2>&1 || die 'The Go controller command is missing'
        command oremctl "$@"
        return
    fi
    fingerprint=$({ sha256sum "$ROOT/apps/go.mod"; find "$ROOT/apps/cmd/oremctl" "$ROOT/apps/internal/stackstate" "$ROOT/apps/internal/profiles" "$ROOT/apps/internal/controller" -name '*.go' -type f -print0 | sort -z | xargs -0 sha256sum; } | sha256sum)
    cache="$ROOT/.state/ctl-bin"
    [ ! -L "$ROOT/.state" ] && [ ! -L "$cache" ] || die 'Private controller cache must not be a symlink'
    mkdir -p "$cache"
    binary="$cache/${fingerprint%% *}"
    if [ ! -x "$binary" ]; then
        build_tmp=$(mktemp "$cache/.build.XXXXXX")
        if command -v go >/dev/null 2>&1; then
            if ! go -C "$ROOT/apps" build -trimpath -o "$build_tmp" ./cmd/oremctl; then rm -f "$build_tmp"; return 1; fi
        else
            if ! docker build --target ctl -t orem-ctl:local "$ROOT" >/dev/null ||
               ! docker run --rm --network none --entrypoint cat orem-ctl:local /usr/local/bin/oremctl > "$build_tmp"; then
                rm -f "$build_tmp"
                return 1
            fi
        fi
        chmod 700 "$build_tmp"
        mv "$build_tmp" "$binary"
    fi
    "$binary" "$@"
}

. "$ROOT/lib/users.sh"
. "$ROOT/lib/routes.sh"
. "$ROOT/lib/nodes.sh"

case "$action" in
    backup) oremctl backup "$ROOT" "$2"; exit $? ;;
    restore) oremctl restore "$2" "$3"; exit $? ;;
esac

load_env
defaults
if [ "$action" = setup ] || [ "$action" = generate ]; then configure; fi
[ -f .env ] || die 'Run sh ctl setup or copy .env.example to .env'
validate_settings

if [ "$action" = node ]; then
    shift
    nodes_command "$@"
    exit 0
fi

case "$action" in
    topology|subscription-feed) routes_load ;;
esac

if [ "$action" = topology ]; then
    routes_topology
    exit 0
fi

if [ "$action" = subscription-feed ]; then
    subscription_feed
    exit 0
fi

if [ "$action" = route ] && [ "${2:-}" = remove ] &&
    [ "${STACK_PANEL:-off}" = on ] && [ "${CTL_LOCAL_ROUTE_REMOVE:-}" != 1 ]; then
    nodes_command remove-route "$3"
    exit $?
fi

case "$action" in
    user|users)
        users_command "$@"
        exit $?
        ;;
    route)
        shift
        oremctl transaction "$ROOT" route "$@"
        exit $?
        ;;
    setup|generate|client|validate|up)
        [ ! -L .state ] || die '.state must not be a symlink'
        mkdir -p .state
        [ ! -e .state/lock ] && [ ! -L .state/lock ] || die 'Another setup is running (or remove a stale .state/lock after checking)'
        [ ! -L .state/controller.lock ] || die 'Controller lock must not be a symlink'
        exec 9>.state/controller.lock
        flock -n 9 || die 'Another setup is running'
        trap 'exit 130' INT
        trap 'exit 143' TERM HUP
        routes_load
        users_prepare
        users_generate .state/users
        printf 'Private client files: %s/clients/ (one directory per user).\n' "$ROOT"
        ;;
esac

case "$action" in
    generate|client) exit 0 ;;
    check)
        command -v curl >/dev/null 2>&1 || die 'curl is required'
        curl --fail --silent --show-error --connect-timeout 10 --max-time 30 "https://$NAIVE_DOMAIN/" >/dev/null
        printf 'Public HTTPS site responds with a trusted certificate. Test the authenticated tunnel from your client separately.\n'
        exit 0
        ;;
esac


docker_required
compose config --quiet
case "$action" in
    setup|up|validate)
        if [ "$action" != validate ] && [ -f .state/deployed-mode ] &&
            [ "$(cat .state/deployed-mode)" != "$TRAEFIK_MODE" ]; then
            die 'Stop the previous deployment with sh ctl down before switching TRAEFIK_MODE'
        fi
        prepare_network
        [ ! -L data ] && [ ! -L data/caddy ] && [ ! -L data/config ] || die 'Data directories must not be symlinks'
        mkdir -p data/caddy data/config
        chmod 700 data data/caddy data/config
        if [ "${STACK_ENROLLMENT:-off}" = on ]; then
            sh "$ROOT/deploy/exit/init-relay-pki.sh"
        fi
        set -- naive auth
        if [ "${STACK_PANEL:-off}" = on ]; then set -- "$@" panel; fi
        if [ "${STACK_ENROLLMENT:-off}" = on ]; then set -- "$@" enrollment-issuer; fi
        compose build "$@"
        validate_caddy
        [ "$action" != validate ] || exit 0
        compose up -d --wait --wait-timeout 180
        printf '%s\n' "$TRAEFIK_MODE" > .state/deployed-mode
        touch .state/live-auth
        printf 'Containers are healthy. Certificate issuance may still be in progress.\nRun: sh ctl check\n'
        ;;
    down)
        compose --profile bundled down
        rm -f .state/deployed-mode .state/live-auth
        ;;
    renewal-alert-test)
        [ "${STACK_ENROLLMENT:-off}" = on ] || die 'Enable STACK_ENROLLMENT first'
        compose run --rm --no-deps gateway-renewal -mode renewal-alert-test
        ;;
    status) compose ps ;;
    logs) compose logs --tail 100 ;;
esac
