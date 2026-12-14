#!/bin/bash

# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

ADMIN_PASSWD=admin123!
ADMIN_DN="cn=admin,dc=valkey,dc=io"

# Seconds to wait for each LDAP server to answer before giving up
WAIT_TIMEOUT="${WAIT_TIMEOUT:-60}"

# The published port accepts connections as soon as the container starts,
# before slapd has finished bootstrapping, so ask slapd itself inside the
# container until it answers.
wait_for_slapd() {
    local container="$1" waited=0
    until docker exec "$container" ldapsearch -x -H ldap://localhost -b "" -s base > /dev/null 2>&1; do
        if [ "$waited" -ge "$WAIT_TIMEOUT" ]; then
            echo "ERROR: LDAP server in container '$container' did not answer within ${WAIT_TIMEOUT}s" >&2
            exit 1
        fi
        echo "Waiting for LDAP server in container '$container'"
        sleep 1
        waited=$((waited + 1))
    done
}

for container in ldap ldap-2; do
    wait_for_slapd "$container"
    docker exec -i "$container" ldapadd -x -w "${ADMIN_PASSWD}" -D "${ADMIN_DN}" < test/ldap_users.txt \
        || { echo "ERROR: failed to load test users into '$container'" >&2; exit 1; }
done
