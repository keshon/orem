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
