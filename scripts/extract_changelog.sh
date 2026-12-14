#!/bin/bash


# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1


VERSION="$1"
if [ -z "$VERSION" ]; then
    echo "Usage: $0 <version>"
    exit 1
fi

awk -v pattern="^## \\\[$VERSION\\\]" '$0 ~ pattern {flag=1; next} flag && $0 ~ "^## \\[" {flag=0} flag {print}' CHANGELOG.md

