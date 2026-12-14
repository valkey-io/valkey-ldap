#!/bin/bash

# Run from the repository root, whatever the current directory or the
# name of the checkout folder.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

./packaging/build_srpm.sh

SRPM=`ls valkey-ldap-*.rpm`

TMPDIR=`mktemp -d`
mv $SRPM $TMPDIR
cd $TMPDIR

mock  --rebuild --enable-network --resultdir=$TMPDIR $* $SRPM

echo "RPM is in $TMPDIR"
