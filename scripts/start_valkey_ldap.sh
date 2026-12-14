#!/bin/bash

# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

VALKEY_VERSION=
if [ -z "$1" ]; then
    VALKEY_VERSION=8.1
else
    VALKEY_VERSION=$1
fi

# Seconds to wait for each server to accept connections before giving up
WAIT_TIMEOUT="${WAIT_TIMEOUT:-60}"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

# Check prerequisites before doing anything else
for cmd in cargo docker nc; do
    command -v "$cmd" > /dev/null 2>&1 || die "'$cmd' is not installed or not in PATH"
done
docker compose version > /dev/null 2>&1 || die "'docker compose' (Compose v2) is not available"
docker info > /dev/null 2>&1 || die "cannot reach the Docker daemon; is it running?"

cargo build || die "cargo build failed"

DOCKER_COMPOSE_RUNNING="$(docker compose ls --filter name=valkey-ldap -q)"
DOCKER_COMPOSE_SERVICE="valkey-${VALKEY_VERSION}"
DOCKER_COMPOSE_CONFIG_FILE="./scripts/docker/docker-compose.yaml"
DOCKER_COMPOSE_RUNNING_CONTAINERS="$(docker compose -f "${DOCKER_COMPOSE_CONFIG_FILE}" ps --status=running | grep "${DOCKER_COMPOSE_SERVICE}" | wc -l)"

if [ -n "${DOCKER_COMPOSE_RUNNING}" ] && [ "${DOCKER_COMPOSE_RUNNING_CONTAINERS}" -eq 3 ]; then
    echo "The LDAP and Valkey servers are already running"
else
    # Something else listening on these ports would silently stand in for the
    # containers, and the tests would run against it.
    for port in 6379 389 390; do
        if nc -z localhost "$port" > /dev/null 2>&1; then
            die "port $port is already in use by another process; stop it first"
        fi
    done

    ./scripts/docker/create-valkey-dockerfile.sh "${VALKEY_VERSION}" || die "failed to create the Valkey Dockerfile"
    pushd scripts/docker > /dev/null || die "scripts/docker not found"

    # Build all images first and never pull: the images are local only, and
    # ldap-2 reuses the image that the ldap service builds.
    docker compose --profile "${DOCKER_COMPOSE_SERVICE}" build || die "failed to build the container images"
    if ! docker compose --profile "${DOCKER_COMPOSE_SERVICE}" up -d --pull never --wait; then
        echo "ERROR: containers failed to start; container logs follow" >&2
        docker compose --profile "${DOCKER_COMPOSE_SERVICE}" ps -a >&2
        docker compose --profile "${DOCKER_COMPOSE_SERVICE}" logs --tail 200 >&2
        exit 1
    fi
    docker compose --profile "${DOCKER_COMPOSE_SERVICE}" logs -f > /tmp/valkey-ldap.log 2>&1 &

    popd > /dev/null || exit 1
fi

wait_for_port() {
    local name="$1" port="$2" container="$3" waited=0
    until nc -z localhost "$port" > /dev/null 2>&1; do
        if [ -n "$container" ] && [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != "true" ]; then
            echo "ERROR: container '$container' is not running; last logs:" >&2
            docker logs --tail 200 "$container" >&2
            exit 1
        fi
        if [ "$waited" -ge "$WAIT_TIMEOUT" ]; then
            die "$name did not come up on port $port within ${WAIT_TIMEOUT}s"
        fi
        echo "Waiting for $name"
        sleep 1
        waited=$((waited + 1))
    done
}

wait_for_port "Valkey server" 6379 valkey
wait_for_port "LDAP server" 389 ldap

./scripts/populate_ldap.sh
