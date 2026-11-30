#!/bin/sh
set -eu
socket=/run/safeline-access-policy/admin.sock
request() { curl --silent --show-error --fail-with-body --unix-socket "$socket" "$@"; }
case "${1:-}" in
    config) request http://localhost/config ;;
    bans) request http://localhost/bans ;;
    apply) test "$#" = 2; request -X PUT -H 'Content-Type: application/json' --data-binary "@$2" http://localhost/config ;;
    unban)
        test "$#" = 3
        python3 -c 'import json,sys; print(json.dumps({"site":sys.argv[1],"ip":sys.argv[2]}))' "$2" "$3" |
            request -X DELETE -H 'Content-Type: application/json' --data-binary @- http://localhost/bans
        ;;
    sites)
        docker exec safeline-selfbuild-pg psql -X -v ON_ERROR_STOP=1 -U lab -d lab -c             'SELECT id, server_names, ports FROM mgt_website ORDER BY id'
        ;;
    *) echo 'Usage: safeline-policyctl {sites|config|apply CONFIG.json|bans|unban SITE IP}' >&2; exit 2 ;;
esac
