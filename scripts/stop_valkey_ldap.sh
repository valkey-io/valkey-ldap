#!/bin/bash

# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

DOCKER_COMPOSE_RUNNING=`docker compose ls --filter name=valkey-ldap -q`

if [ -z $DOCKER_COMPOSE_RUNNING ]; then
    echo "ERROR: valkey and ldap containers are not running"
    exit 1
fi

pushd scripts/docker > /dev/null

docker compose --profile valkey-7.2 down
docker compose --profile valkey-8.0 down
docker compose --profile valkey-8.1 down
docker compose rm -f valkey-7.2 valkey-8.0 valkey-8.1

popd > /dev/null
