#!/usr/bin/env bash
set -euo pipefail
umask 0022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

PKG_NAME="ate-pkcs11"
PKG_VERSION="$(awk -F'"' '/^version *= *"/ {print $2; exit}' Cargo.toml)"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
DEB_NAME="${PKG_NAME}_${PKG_VERSION}_${ARCH}.deb"
BUILD_ROOT="${PROJECT_DIR}/target/deb-staging/${PKG_NAME}_${PKG_VERSION}_${ARCH}"

echo "📦 [1/3] Compilazione release di smartcard_driver (libate_pkcs11.so + smartcard-tool)..."
REMAP_FLAGS="--remap-path-prefix=${PROJECT_DIR}=smartcard_driver --remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=cargo --remap-path-prefix=${RUSTUP_HOME:-${HOME}/.rustup}=rustup --remap-path-prefix=${HOME}=home/builder"
RUSTFLAGS="${REMAP_FLAGS}${RUSTFLAGS:+ ${RUSTFLAGS}}" cargo build --release --offline || RUSTFLAGS="${REMAP_FLAGS}${RUSTFLAGS:+ ${RUSTFLAGS}}" cargo build --release

echo "📂 [2/3] Preparazione struttura pacchetto Debian (${DEB_NAME})..."
rm -rf "${BUILD_ROOT}"
mkdir -p "${BUILD_ROOT}/DEBIAN"
chmod 0755 "${BUILD_ROOT}" "${BUILD_ROOT}/DEBIAN"
mkdir -p "${BUILD_ROOT}/etc/ld.so.conf.d"
mkdir -p "${BUILD_ROOT}/etc/pkcs11/modules"
mkdir -p "${BUILD_ROOT}/usr/local/bin"
mkdir -p "${BUILD_ROOT}/usr/local/lib/pkcs11"

# Libreria PKCS#11 condivisa (Cryptoki v2.40 completa)
install -m 0755 "${PROJECT_DIR}/target/release/libsmartcard_driver.so" "${BUILD_ROOT}/usr/local/lib/pkcs11/libate_pkcs11.so"
strip --strip-unneeded "${BUILD_ROOT}/usr/local/lib/pkcs11/libate_pkcs11.so" 2>/dev/null || true

# CLI diretta PC/SC & wrapper firma PKCS#11
install -m 0755 "${PROJECT_DIR}/target/release/smartcard-tool" "${BUILD_ROOT}/usr/local/bin/smartcard-tool"
strip --strip-unneeded "${BUILD_ROOT}/usr/local/bin/smartcard-tool" 2>/dev/null || true
install -m 0755 "${PROJECT_DIR}/scripts/ate-sign" "${BUILD_ROOT}/usr/local/bin/ate-sign"

# Configurazione p11-kit e dynamic linker
install -m 0644 "${PROJECT_DIR}/resources/ate.module" "${BUILD_ROOT}/etc/pkcs11/modules/ate.module"
install -m 0644 "${PROJECT_DIR}/resources/ate_pkcs11.conf" "${BUILD_ROOT}/etc/ld.so.conf.d/ate_pkcs11.conf"

# Calcolo Installed-Size in KB
INSTALLED_SIZE="$(du -sk "${BUILD_ROOT}" | cut -f1)"

# DEBIAN/control
cat << EOF > "${BUILD_ROOT}/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: pcscd, libpcsclite1, p11-kit, opensc, libc6 (>= 2.34)
Recommends: zenity
Provides: smartcard-driver
Maintainer: Smart Card Suite Maintainers <root@localhost>
Description: Modulo PKCS#11 v2.40 nativo e CLI per Smart Card Modello ATe e CNS
 Driver nativo in Rust con implementazione completa OASIS Cryptoki v2.40
 (68 funzioni esportate in CK_FUNCTION_LIST) per Smart Card Modello ATe
 (Oberthur / IDEMIA COSMO ID/ONE v7 & v9, Incard CMD-2/CMCC, CardOS CMD-1)
 e Carta Nazionale dei Servizi (CNS).
 .
 Include:
  * /usr/local/lib/pkcs11/libate_pkcs11.so (modulo PKCS#11 per p11-kit, NSS, PAM)
  * /etc/pkcs11/modules/ate.module (registrazione automatica p11-kit)
  * /usr/local/bin/smartcard-tool (CLI diagnostica PC/SC, PIN/PUK, firma)
  * /usr/local/bin/ate-sign (helper firma digitale PKCS#11 via pkcs11-tool)
EOF
chmod 0644 "${BUILD_ROOT}/DEBIAN/control"

# DEBIAN/conffiles
cat << 'EOF' > "${BUILD_ROOT}/DEBIAN/conffiles"
/etc/pkcs11/modules/ate.module
/etc/ld.so.conf.d/ate_pkcs11.conf
EOF
chmod 0644 "${BUILD_ROOT}/DEBIAN/conffiles"

# DEBIAN/postinst
cat << 'EOF' > "${BUILD_ROOT}/DEBIAN/postinst"
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    ldconfig || true
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now pcscd.socket >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/postinst"

# DEBIAN/postrm
cat << 'EOF' > "${BUILD_ROOT}/DEBIAN/postrm"
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    ldconfig || true
fi
exit 0
EOF
chmod 0755 "${BUILD_ROOT}/DEBIAN/postrm"

echo "🔨 [3/3] Generazione pacchetto ${DEB_NAME}..."
dpkg-deb --build --root-owner-group "${BUILD_ROOT}" "${PROJECT_DIR}/${DEB_NAME}"
echo "✅ Pacchetto creato: ${PROJECT_DIR}/${DEB_NAME}"
