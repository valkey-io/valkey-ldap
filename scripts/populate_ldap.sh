#!/bin/bash

# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

ADMIN_PASSWD=admin123!
ADMIN_DN="cn=admin,dc=valkey,dc=io"
USERS_FILE=test/ldap_users.txt

# Seconds to keep trying per LDAP server before giving up
WAIT_TIMEOUT="${WAIT_TIMEOUT:-60}"

# True when every entry of USERS_FILE exists in the server of the container.
all_entries_present() {
    local container="$1" dn
    while IFS= read -r dn; do
        docker exec "$container" ldapsearch -x -H ldap://localhost -w "${ADMIN_PASSWD}" -D "${ADMIN_DN}" \
            -b "$dn" -s base dn > /dev/null 2>&1 || return 1
    done < <(sed -n 's/^dn: *//p' "${USERS_FILE}")
}

# The osixia/openldap image starts slapd once to configure itself and then
# restarts it, so a server that answered a moment ago can refuse the next
# connection. Load the users with -c (continue past entries that already exist)
# and retry until all of them can be read back.
load_users() {
    local container="$1" waited=0
    until all_entries_present "$container"; do
        if [ "$waited" -ge "$WAIT_TIMEOUT" ]; then
            echo "ERROR: could not load the test users into '$container' within ${WAIT_TIMEOUT}s" >&2
            docker exec -i "$container" ldapadd -c -x -w "${ADMIN_PASSWD}" -D "${ADMIN_DN}" < "${USERS_FILE}" >&2
            exit 1
        fi
        docker exec -i "$container" ldapadd -c -x -w "${ADMIN_PASSWD}" -D "${ADMIN_DN}" < "${USERS_FILE}" > /dev/null 2>&1
        all_entries_present "$container" && break
        sleep 1
        waited=$((waited + 1))
    done
    echo "Test users loaded into '$container'"
}

load_users ldap
load_users ldap-2
