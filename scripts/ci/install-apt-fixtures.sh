#!/usr/bin/env bash
set -euo pipefail

# hosted runners often already have the fixtures, including openssh-server.
fixtures_installed() {
  local package
  for package in "$@"; do
    # a versioned client can satisfy the deployment test without the metapackage.
    if [[ $package == postgresql-client ]]; then
      psql --version 2>/dev/null | awk '{split($3, version, "."); exit !(version[1] >= 16)}' || return 1
      continue
    fi
    [[ $(dpkg-query -W -f='${Status}' "$package" 2>/dev/null) == "install ok installed" ]] || return 1
  done
}
if fixtures_installed "$@"; then
  echo "Already installed: $*"
  exit 0
fi

# use an independent source list: the runner's file can change during boot.
# keep signature checks and exclude unrelated third-party repositories.
# shellcheck source=/dev/null
source /etc/os-release
sources=$(mktemp --suffix=.sources)
trap 'rm -f "$sources"' EXIT
cat >"$sources" <<EOF
Types: deb
URIs: https://archive.ubuntu.com/ubuntu/
Suites: ${VERSION_CODENAME} ${VERSION_CODENAME}-updates
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu/
Suites: ${VERSION_CODENAME}-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
apt_options=(
  -o "Dir::Etc::sourcelist=$sources"
  -o Dir::Etc::sourceparts=-
  -o Acquire::Languages=none
  -o Acquire::Retries=2
  -o Acquire::http::Timeout=15
  -o Acquire::https::Timeout=15
)
apt-get "${apt_options[@]}" -o APT::Update::Error-Mode=any update
apt-get "${apt_options[@]}" install --yes --no-install-recommends "$@"
