#!/usr/bin/env bash
# Instalador de pqc-monitor para macOS sin cuenta de Apple Developer (coste 0).
#
# Descarga el release con curl (curl no aplica el atributo de cuarentena), verifica
# el checksum si está disponible, firma el bundle en modo ad-hoc y lo abre. Al no
# haber cuarentena ni firma inválida, Gatekeeper no muestra el aviso de "dañado".
#
# Uso:
#   ./scripts/install-macos.sh                 # última release publicada
#   VERSION=v0.1.1 ./scripts/install-macos.sh  # versión concreta
#   DEST=~/Applications ./scripts/install-macos.sh
set -euo pipefail

VERSION="${VERSION:-latest}"
REPO="${REPO:-franciscohoracio/pqctop}"

if [[ "${VERSION}" == "latest" ]]; then
  VERSION="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" | sed 's#.*/tag/##')"
  if [[ -z "${VERSION}" ]]; then
    echo "No se pudo resolver la última versión; indica VERSION=vX.Y.Z" >&2
    exit 1
  fi
fi

case "$(uname -m)" in
  arm64) ARCH=arm64 ;;
  x86_64) ARCH=amd64 ;;
  *) echo "Arquitectura no soportada: $(uname -m)" >&2; exit 1 ;;
esac

ZIP="pqc-monitor_${VERSION}_darwin_${ARCH}.zip"
BASE="https://github.com/${REPO}/releases/download/${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

echo "Descargando ${BASE}/${ZIP}"
curl -fL --retry 3 --progress-bar -o "${TMP}/${ZIP}" "${BASE}/${ZIP}"

if curl -fsL -o "${TMP}/checksums.txt" "${BASE}/checksums.txt"; then
  echo "Verificando SHA-256..."
  ( cd "${TMP}" && shasum -a 256 -c checksums.txt --ignore-missing )
else
  echo "Aviso: no se encontró checksums.txt; se omite la verificación." >&2
fi

ditto -x -k "${TMP}/${ZIP}" "${TMP}/out"

DEST="${DEST:-/Applications}"
mkdir -p "${DEST}" 2>/dev/null || true
if [[ ! -w "${DEST}" ]]; then
  echo "Sin permiso de escritura en ${DEST}; se usa ${HOME}/Applications" >&2
  DEST="${HOME}/Applications"
  mkdir -p "${DEST}"
fi

rm -rf "${DEST}/pqc-monitor.app"
mv "${TMP}/out/pqc-monitor.app" "${DEST}/pqc-monitor.app"

# Firma ad-hoc: válida para macOS, sin certificado de pago.
codesign --force --deep --sign - --identifier io.pqc-monitor.app "${DEST}/pqc-monitor.app"
# curl no marca cuarentena, pero se limpia por si el zip la traía.
xattr -dr com.apple.quarantine "${DEST}/pqc-monitor.app" 2>/dev/null || true

echo "Instalado en ${DEST}/pqc-monitor.app"
open "${DEST}/pqc-monitor.app"
