# Maintainer: vispobish <vispobish01@gmail.com>
pkgname=torjet
pkgver=1.0.1
pkgrel=1
pkgdesc="Daemonized transparent Tor & split-tunneling engine with nftables leak protection and TUI for Linux"
arch=('x86_64' 'aarch64')
license=('MIT')
depends=('tor' 'nftables' 'curl' 'iproute2')
optdepends=(
  'lyrebird: obfs4 and webtunnel pluggable transports'
  'snowflake-client: snowflake pluggable transport'
)
makedepends=('cargo')
backup=('etc/torjet/config.toml')

build() {
  cd "$startdir"
  cargo build --release --locked
}

package() {
  cd "$startdir"
  install -Dm755 "target/release/torjet" "$pkgdir/usr/local/bin/torjet"
  install -Dm644 "torjet.service" "$pkgdir/usr/lib/systemd/system/torjet.service"
}
