# Select the active or candidate route file. The Go command owns its model.
routes_load() {
    route_file=${1:-routes.conf}
    if [ "$#" -eq 0 ] && { [ -e .state/routes.conf ] || [ -L .state/routes.conf ]; }; then
        route_file=.state/routes.conf
    fi
    catalog_file=$route_file
    oremctl check-catalog "$catalog_file" || die 'Invalid routes.conf: check route IDs, endpoints, loops and shared relay next hops'
}

routes_topology() {
    oremctl topology "$catalog_file"
}

routes_reconnect() {
    reconnect_action=$1
    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    oremctl change-route "$catalog_file" .state/users "$@" > "$route_candidate"
    routes_load "$route_candidate"
    if [ "$reconnect_action" = plan-reconnect ]; then
        cat "$route_candidate"
        return
    fi
    publish_routes
}

route_remove() {
    route_command remove "$1"
}

route_command() {
    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    oremctl change-route "$catalog_file" .state/users "$@" > "$route_candidate"
    routes_load "$route_candidate"
    if [ "$1" = node-label ] && [ "$#" -eq 3 ]; then
        if [ "$(id -u)" = 0 ]; then chown --reference=.state/users "$route_candidate"; fi
        mv "$route_candidate" .state/routes.conf
        route_candidate=
        return
    fi
    publish_routes
}

publish_routes() {
    if [ "$(id -u)" = 0 ]; then chown --reference=.state/users "$route_candidate"; fi
    route_exports_dirty=true
    users_generate .state/users
    mv "$route_candidate" .state/routes.conf
    route_candidate=
    route_exports_dirty=false
}
