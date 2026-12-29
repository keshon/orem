#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/upstream/scripts"
export PATH="$work/bin:$PATH"
export HOME="$work/home"
mkdir "$HOME"
export CALLS="$work/calls" LIVE="$work/live" TAG="$work/tag"
export OLD_IMAGE=sha256:old NEW_IMAGE=sha256:new
cat > "$work/bin/docker" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = compose ]; then
    shift
    saved=false
    while [ "$1" = --profile ] || [ "$1" = -f ] || [ "$1" = --project-directory ]; do
        case "$2" in */orem-controller-backup.*/compose.yaml) saved=true ;; esac
        shift 2
    done
    if [ "${FAIL_COMPOSE:-0}" = 1 ] && [ -f release.txt ] && [ "$saved" = false ]; then
        echo 'Invalid candidate Compose configuration' >&2
        exit 1
    fi
    case "$*" in
        'config --environment')
            if [ "${DEFAULT_REGISTRY:-0}" != 1 ]; then
                printf 'OREM_PANEL_IMAGE=registry.example.com/orem/panel\nOREM_CADDY_IMAGE=registry.example.com/orem/caddy\nOREM_AUTH_IMAGE=registry.example.com/orem/auth\n'
            fi
            echo STACK_ENROLLMENT=on ;;
        'config --services')
            printf 'naive\npanel\n'
            if [ "${NATIVE_EXIT:-0}" != 1 ]; then echo auth; fi ;;
        'config') echo 'name: naive-proxy-stack' ;;
        'config --quiet') ;;
        'ps -q auth') if [ "${AUTH_STOPPED:-0}" != 1 ]; then echo auth; fi ;;
        'ps -q '*) echo "$3" ;;
        'stop panel naive auth'|'stop panel naive') ;;
        'run --rm --no-deps naive caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile') [ "${FAIL_CONFIG:-0}" = 0 ] ;;
        'up -d --no-build --no-deps --force-recreate --wait --wait-timeout 180 '*)
            shift 8
            for service do
                cp "$TAG-$service" "$LIVE-$service"
                if [ "$(cat "$LIVE-$service")" = "$NEW_IMAGE-$service" ]; then
                    printf committed > .state/activation-receipt
                fi
                if [ "${FAIL_ACTIVATE:-0}" = 1 ] && [ "$service" = auth ] &&
                    [ "$(cat "$LIVE-$service")" = "$NEW_IMAGE-$service" ]; then exit 1; fi
            done ;;
        *) echo "Unexpected Compose call: $*" >&2; exit 1 ;;
    esac
    exit
fi
case "$*" in
    'inspect --format {{.Config.Image}} '*)
        case "$4" in naive) echo naive-proxy-caddy:local ;; *) echo "naive-proxy-$4:local" ;; esac ;;
    'inspect --format {{.Image}} '*) cat "$LIVE-$4" ;;
    'inspect --format {{.State.Running}} '*) echo true ;;
    'inspect --format {{if .State.Health}}{{.State.Health.Status}}{{end}} '*)
        if [ "${FAIL_COMPONENT:-}" = "$4" ] && [ "$(cat "$LIVE-$4")" = "$NEW_IMAGE-$4" ]; then echo unhealthy; else echo healthy; fi ;;
    'manifest inspect '*)
        if [ "${FAIL_LOOKUP:-0}" = 1 ]; then echo 'registry unavailable' >&2; exit 1; fi
        case "$*" in
            *":$PUBLISHED_VERSION") echo '{}' ;;
            *"panel:$PENDING_VERSION") echo '{}' ;;
            *) echo 'no such manifest' >&2; exit 1 ;;
        esac ;;
    'pull '*)
        case "$2" in *"/${FAIL_PULL:-never}:"*) exit 1 ;; esac ;;
    'image inspect --format {{.Id}} '*)
        case "$5" in *caddy:*) echo "$NEW_IMAGE-naive" ;; *auth:*) echo "$NEW_IMAGE-auth" ;; *panel:*) echo "$NEW_IMAGE-panel" ;; *) exit 1 ;; esac ;;
    'tag '*)
        case "$3" in naive-proxy-caddy:*) service=naive ;; naive-proxy-auth:*) service=auth ;; naive-proxy-panel:*) service=panel ;; *) exit 1 ;; esac
        case "$3" in
            *:rollback-*) printf '%s\n' "$2" > "$TAG-rollback-$service" ;;
            *:local)
                case "$2" in *:rollback-*) cat "$TAG-rollback-$service" > "$TAG-$service" ;; *) printf '%s\n' "$2" > "$TAG-$service" ;; esac ;;
        esac ;;
    *) echo "Unexpected Docker call: $*" >&2; exit 1 ;;
esac
SH
cat > "$work/bin/curl" <<'SH'
#!/bin/sh
set -eu
if [ "${FAIL_HEALTH:-0}" = 1 ] && [ "$(cat "$LIVE-panel")" = "$NEW_IMAGE-panel" ]; then
    exit 22
fi
SH
cat > "$work/bin/sleep" <<'SH'
#!/bin/sh
exit 0
SH
# Git for Windows lacks flock; CI exercises the real Linux locks.
if ! command -v flock >/dev/null 2>&1; then
    cp "$work/bin/sleep" "$work/bin/flock"
fi
chmod +x "$work/bin/"*
cd "$work/upstream"
git init -q -b main
git -c user.name=Test -c user.email=test@example.com commit --allow-empty -qm initial
old=$(git rev-parse HEAD)
cp "$root/scripts/update-controller.sh" "$work/upstream/scripts/"
echo version > release.txt
git add release.txt scripts
git -c user.name=Test -c user.email=test@example.com commit -qm release
version=$(git rev-parse HEAD)
export PUBLISHED_VERSION="$version"
echo pending > release.txt
git add release.txt
git -c user.name=Test -c user.email=test@example.com commit -qm pending
pending=$(git rev-parse HEAD)
export PENDING_VERSION="$pending"
git clone -q "$work/upstream" "$work/controller"
cd "$work/controller"
git reset -q --hard "$old"
mkdir -p scripts
cp "$root/scripts/update-controller.sh" scripts/update-controller.sh
mkdir -p .state clients data/caddy data/config data/node-policy
printf registration-token > .state/nodes.json
printf signing-key > data/node-policy/key
printf certificate > data/caddy/cert
printf configuration > data/config/config.json
printf override > compose.override.yaml
printf 'private registry\n' > .state/users
printf 'saved routes\n' > .state/routes.conf
printf 'configuration\n' > .env
printf 'subscription\n' > clients/client.txt
cp .state/users "$work/users"
cp .state/routes.conf "$work/routes"
cp clients/client.txt "$work/subscription"
for service in auth naive panel; do
    echo "$OLD_IMAGE-$service" > "$LIVE-$service"
    echo "$OLD_IMAGE-$service" > "$TAG-$service"
done

for component in auth caddy panel; do
    FAIL_PULL=$component sh scripts/update-controller.sh "$version" && exit 1
done
[ "$(git rev-parse HEAD)" = "$old" ]
! grep -q 'stop panel' "$CALLS"

AUTH_STOPPED=1 sh scripts/update-controller.sh "$version" && exit 1
FAIL_LOOKUP=1 sh scripts/update-controller.sh && exit 1
[ "$(git rev-parse HEAD)" = "$old" ]
! grep -q 'stop panel' "$CALLS"

git checkout -q --detach "$old"
assert_state() {
    [ "$(cat .state/nodes.json)" = registration-token ]
    [ "$(cat data/node-policy/key)" = signing-key ]
    cmp .state/users "$work/users"
    cmp .state/routes.conf "$work/routes"
    cmp clients/client.txt "$work/subscription"
    [ "$(cat data/caddy/cert)" = certificate ]
    [ "$(cat data/config/config.json)" = configuration ]
    [ "$(cat .env)" = configuration ]
    [ "$(cat compose.override.yaml)" = override ]
}
for fault in FAIL_HEALTH=1 FAIL_COMPONENT=auth FAIL_COMPONENT=naive FAIL_CONFIG=1 FAIL_ACTIVATE=1 FAIL_COMPOSE=1; do
    env "$fault" sh scripts/update-controller.sh "$version" && exit 1
    [ "$(git rev-parse HEAD)" = "$old" ]
    for service in auth naive panel; do
        [ "$(cat "$LIVE-$service")" = "$OLD_IMAGE-$service" ]
    done
    [ -f scripts/update-controller.sh ]
    ! git symbolic-ref -q HEAD
    assert_state
    if [ "$fault" != FAIL_CONFIG=1 ] && [ "$fault" != FAIL_COMPOSE=1 ]; then
        [ "$(cat .state/activation-receipt)" = committed ]
    fi
done

DEFAULT_REGISTRY=1 sh scripts/update-controller.sh
[ "$(git rev-parse HEAD)" = "$version" ]
[ "$(cat "$LIVE-panel")" = "$NEW_IMAGE-panel" ]
! git symbolic-ref -q HEAD
git ls-files --error-unmatch scripts/update-controller.sh >/dev/null
cmp .state/users "$work/users"
cmp .state/routes.conf "$work/routes"
cmp clients/client.txt "$work/subscription"
grep -q "pull ghcr.io/keshon/orem-panel:$version" "$CALLS"
grep -q "pull registry.example.com/orem/panel:$version" "$CALLS"
grep -q "manifest inspect ghcr.io/keshon/orem-panel:$pending" "$CALLS"
! grep -q "pull ghcr.io/keshon/orem-panel:$pending" "$CALLS"
stops=$(grep -c 'stop panel' "$CALLS")
DEFAULT_REGISTRY=1 sh scripts/update-controller.sh
[ "$(grep -c 'stop panel' "$CALLS")" = "$stops" ]
for archive in "$HOME"/orem-controller-backup.*/state.tar.gz; do
    gzip -t "$archive"
    for entry in .state/users .state/routes.conf clients/client.txt data/caddy/cert data/config/config.json .state/nodes.json data/node-policy/key; do
        tar -tzf "$archive" | grep -qx "$entry"
    done
    grep -qx 'name: naive-proxy-stack' "$(dirname "$archive")/compose.yaml"
    [ "$(wc -l < "$(dirname "$archive")/images")" -eq 3 ]
    [ "$(wc -l < "$(dirname "$archive")/rollback-tags")" -eq 3 ]
done
grep -q 'compose -f compose.yaml --profile panel -f deploy/exit/enrollment.compose.yaml --profile enrollment -f compose.override.yaml up ' "$CALLS"
for component in auth caddy panel; do
    grep -q "pull ghcr.io/keshon/orem-$component:$version" "$CALLS"
    grep -q "pull registry.example.com/orem/$component:$version" "$CALLS"
done
# The effective Compose model excludes auth after native exit adoption.
export NATIVE_EXIT=1 CALLS="$work/native-calls"
echo "$OLD_IMAGE-panel" > "$LIVE-panel"
FAIL_HEALTH=1 sh scripts/update-controller.sh "$version" && exit 1
[ "$(cat "$LIVE-panel")" = "$OLD_IMAGE-panel" ]
sh scripts/update-controller.sh "$version"
[ "$(cat "$LIVE-panel")" = "$NEW_IMAGE-panel" ]
assert_state
grep -q 'stop panel naive$' "$CALLS"
grep -q '180 naive panel$' "$CALLS"
if grep -q auth "$CALLS"; then exit 1; fi
echo 'Controller update tests passed.'
