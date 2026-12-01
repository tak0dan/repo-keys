# Maintainer: tak0dan
pkgname=repo-keys
pkgver=1.0.0
pkgrel=1
pkgdesc="Safe signing-key rotation for a custom pacman repository: pinned fingerprints and signed key statements"
arch=('any')
url="https://github.com/tak0dan/repo-keys"
license=('GPL-3.0-or-later')
depends=('python' 'pacman' 'gnupg')
makedepends=('git')
source=("$pkgname::git+$url.git#tag=v$pkgver")
sha256sums=('SKIP')
# the unit tests use throw-away keys and a stand-in pacman-key; tests/container/run.sh uses the real one
check() { "$srcdir/$pkgname/tests/run.sh"; }
package() {
  cd "$srcdir/$pkgname"
  install -Dm755 bin/repo-keys "$pkgdir/usr/bin/repo-keys"
  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
}
