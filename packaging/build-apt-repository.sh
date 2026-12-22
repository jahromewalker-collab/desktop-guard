#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ $# != 1 || ! -f "$1" ]]; then
    echo "Usage: bash packaging/build-apt-repository.sh outputs/desktop-guard_VERSION_all.deb" >&2
    exit 2
fi
if [[ "$(dpkg-deb -f "$1" Package)" != desktop-guard ]]; then
    echo "The input package must be Desktop Guard." >&2
    exit 2
fi

signing_dir="$PWD/work/apt-signing"
repo="$PWD/docs/apt"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
chmod 755 "$stage"
install -d "$repo" "$stage/repository" "$stage/package/DEBIAN" outputs
version=$(dpkg-deb -f "$1" Version)
install -m644 "$1" "$stage/repository/desktop-guard_${version}_all.deb"
gpg --homedir "$signing_dir" --batch --export 'Desktop Guard APT Repository' \
    > "$stage/repository/desktop-guard-archive-keyring.gpg"
test -s "$stage/repository/desktop-guard-archive-keyring.gpg"

(
    cd "$stage/repository"
    apt-ftparchive packages . > Packages
    gzip -n -c Packages > Packages.gz
    apt-ftparchive -o APT::FTPArchive::Release::Origin='Desktop Guard' \
        -o APT::FTPArchive::Release::Label='Desktop Guard' release . > ../Release
    mv ../Release .
    gpg --homedir "$signing_dir" --batch --local-user 'Desktop Guard APT Repository' \
        --clearsign --output InRelease Release
    gpgv --keyring "$PWD/desktop-guard-archive-keyring.gpg" InRelease
)
install -m644 "$stage/repository/"* "$repo/"
touch docs/.nojekyll

cat > "$stage/package/DEBIAN/control" <<'CONTROL'
Package: desktop-guard-repository
Version: 1.0
Architecture: all
Section: utils
Priority: optional
Maintainer: Desktop Guard contributors
Description: Enable Desktop Guard updates in Linux Mint Update Manager
 Installs the Desktop Guard APT source and its dedicated public signing key.
CONTROL
install -Dm644 "$repo/desktop-guard-archive-keyring.gpg" \
    "$stage/package/usr/share/keyrings/desktop-guard-archive-keyring.gpg"
install -d "$stage/package/etc/apt/sources.list.d" "$stage/package/etc/apt/preferences.d"
cat > "$stage/package/etc/apt/sources.list.d/desktop-guard.sources" <<'SOURCE'
Types: deb
URIs: https://jahromewalker-collab.github.io/desktop-guard/apt/
Suites: ./
Signed-By: /usr/share/keyrings/desktop-guard-archive-keyring.gpg
SOURCE
cat > "$stage/package/etc/apt/preferences.d/desktop-guard" <<'PIN'
Package: desktop-guard
Pin: origin jahromewalker-collab.github.io
Pin-Priority: 500

Package: *
Pin: origin jahromewalker-collab.github.io
Pin-Priority: -1
PIN
chmod 644 "$stage/package/etc/apt/sources.list.d/desktop-guard.sources" \
    "$stage/package/etc/apt/preferences.d/desktop-guard"
install -Dm644 LICENSE "$stage/package/usr/share/doc/desktop-guard-repository/copyright"
dpkg-deb --root-owner-group --build "$stage/package" outputs/desktop-guard-repository_1.0_all.deb
