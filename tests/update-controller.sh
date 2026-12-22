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
case "$*" in
    'compose --profile panel config --environment')
        [ "${DEFAULT_REGISTRY:-0}" = 1 ] || echo 'OREM_PANEL_IMAGE=registry.example.com/orem/panel'
        ;;
    'compose --profile panel config --quiet') ;;
    'compose --profile panel ps -q panel') echo panel ;;
    'inspect --format {{.Config.Image}} panel') echo naive-proxy-panel:local ;;
    'inspect --format {{.Image}} panel') cat "$LIVE" ;;
    'inspect --format {{.State.Running}} panel') echo true ;;
    'manifest inspect '*)
        if [ "${FAIL_LOOKUP:-0}" = 1 ]; then
            echo 'registry unavailable' >&2
            exit 1
        fi
        case "$*" in
            *":$PUBLISHED_VERSION") echo '{}' ;;
            *) echo 'no such manifest' >&2; exit 1 ;;
        esac
        ;;
    'pull registry.example.com/orem/panel:'*) [ "${FAIL_PULL:-0}" = 0 ] ;;
    'pull ghcr.io/keshon/orem-panel:'*) [ "${DEFAULT_REGISTRY:-0}" = 1 ] ;;
    'image inspect --format {{.Id}} '*) echo "$NEW_IMAGE" ;;
    'tag sha256:old naive-proxy-panel:rollback-'*) ;;
    'tag sha256:new naive-proxy-panel:local') echo "$NEW_IMAGE" > "$TAG" ;;
    'tag naive-proxy-panel:rollback-'*' naive-proxy-panel:local') echo "$OLD_IMAGE" > "$TAG" ;;
    'compose --profile panel stop panel') ;;
    'compose --profile panel up -d --no-build --no-deps --force-recreate panel') cp "$TAG" "$LIVE" ;;
    *) echo "Unexpected Docker call: $*" >&2; exit 1 ;;
esac
SH
cat > "$work/bin/curl" <<'SH'
#!/bin/sh
set -eu
if [ "${FAIL_HEALTH:-0}" = 1 ] && [ "$(cat "$LIVE")" = "$NEW_IMAGE" ]; then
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
git clone -q "$work/upstream" "$work/controller"
cd "$work/controller"
git reset -q --hard "$old"
mkdir -p scripts
cp "$root/scripts/update-controller.sh" scripts/update-controller.sh
mkdir .state clients
printf 'private registry\n' > .state/users
printf 'saved routes\n' > .state/routes.conf
printf 'configuration\n' > .env
printf 'subscription\n' > clients/client.txt
cp .state/users "$work/users"
cp .state/routes.conf "$work/routes"
cp clients/client.txt "$work/subscription"
echo "$OLD_IMAGE" > "$LIVE"
echo "$OLD_IMAGE" > "$TAG"

FAIL_PULL=1 sh scripts/update-controller.sh "$version" && exit 1
[ "$(git rev-parse HEAD)" = "$old" ]
! grep -q 'stop panel' "$CALLS"

FAIL_LOOKUP=1 sh scripts/update-controller.sh && exit 1
[ "$(git rev-parse HEAD)" = "$old" ]
! grep -q 'stop panel' "$CALLS"

git checkout -q --detach "$old"
FAIL_HEALTH=1 sh scripts/update-controller.sh "$version" && exit 1
[ "$(git rev-parse HEAD)" = "$old" ]
[ "$(cat "$LIVE")" = "$OLD_IMAGE" ]
[ -f scripts/update-controller.sh ]
! git symbolic-ref -q HEAD
cmp .state/users "$work/users"
cmp .state/routes.conf "$work/routes"
cmp clients/client.txt "$work/subscription"

DEFAULT_REGISTRY=1 sh scripts/update-controller.sh
[ "$(git rev-parse HEAD)" = "$version" ]
[ "$(cat "$LIVE")" = "$NEW_IMAGE" ]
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
    tar -tzf "$archive" | grep -q '^.state/users$'
done
echo 'Controller update tests passed.'
