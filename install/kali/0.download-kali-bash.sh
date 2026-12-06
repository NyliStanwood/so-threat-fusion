#!/usr/bin/env bash

# This script downloads the Kali Linux pre-built VirtualBox image (.7z) and verifies its
# integrity and authenticity, following https://www.kali.org/docs/introduction/download-official-kali-linux-images/
#   1. import the Kali archive key and check its fingerprint
#   2. check that SHA256SUMS is signed by that key (SHA256SUMS.gpg)
#   3. check the image's SHA256 against SHA256SUMS
# A bad signature or a SHA256 mismatch stops the script. A key fingerprint different from
# EXPECTED_FINGERPRINT only warns (as in 0.download-so-bash.sh): check it by hand before using the image.
# The image is saved in the current folder. Example usage:
#   On the UPM server (after scp):  mkdir -p ~/isos/kali && cd ~/isos/kali && bash ~/0.download-kali-bash.sh
#   Git Bash (MINGW64) on Windows:  bash /c/Users/<my_user>/Documents/so-threat-fusion/install/kali/0.download-kali-bash.sh
# Pin a version:     KALI_VERSION=2026.2 bash 0.download-kali-bash.sh   (default: latest release)
# Another image:     KALI_FLAVOUR=vmware bash 0.download-kali-bash.sh   (default: virtualbox)
# Next step: 5.kali-vbox-create.sh (reuses the image if it's in ~/isos/kali)

set -euo pipefail

KALI_VERSION="${KALI_VERSION:-}"          # empty = whatever cdimage.kali.org/current holds
KALI_FLAVOUR="${KALI_FLAVOUR:-virtualbox}"
BASE_URL="https://cdimage.kali.org"
KEY_URL="https://archive.kali.org/archive-key.asc"
KEYSERVER="hkps://keys.openpgp.org"

# Kali Linux Archive Automatic Signing Key (2025), rsa4096, created 2025-04-17, expires 2028-04-17.
# Taken from the official Kali download page. When Kali rotates the key, update this value from that page.
EXPECTED_FINGERPRINT="827C8569F2518CC677FECA1AED65462EC8D5E4C5"

fetch_url() {
  local url="$1"
  local output="$2"

  if command -v curl >/dev/null 2>&1; then
    if [[ "$output" == "-" ]]; then
      curl -fsSL "$url"
    else
      curl -fL -C - "$url" -o "$output"          # -C - resumes a partial download
    fi
  elif command -v wget >/dev/null 2>&1; then
    if [[ "$output" == "-" ]]; then
      wget -q -O - "$url"
    else
      wget -c -q --show-progress "$url" -O "$output"
    fi
  else
    echo "ERROR: need curl or wget installed." >&2
    exit 1
  fi
}

command -v gpg >/dev/null 2>&1 || { echo "ERROR: gpg not found (Windows: install Gpg4win, or use Git Bash's gpg)." >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "ERROR: sha256sum not found." >&2; exit 1; }

# --- Release folder and file name ---------------------------------------------
if [[ -n "${KALI_VERSION}" ]]; then
  RELEASE_URL="${BASE_URL}/kali-${KALI_VERSION}"
else
  RELEASE_URL="${BASE_URL}/current"
fi

echo "==> Looking for the ${KALI_FLAVOUR} image in ${RELEASE_URL}/ ..."
IMAGE=$(fetch_url "${RELEASE_URL}/" - | grep -oE "kali-linux-[0-9.]+-${KALI_FLAVOUR}-amd64\.7z" | head -1 || true)
if [[ -z "${IMAGE}" ]]; then
  echo "ERROR: no kali-linux-*-${KALI_FLAVOUR}-amd64.7z found in ${RELEASE_URL}/"
  echo "       Check https://www.kali.org/get-kali/#kali-virtual-machines and set KALI_VERSION=YYYY.N"
  exit 1
fi
echo "    ${IMAGE}"

# --- 1. Signing key -------------------------------------------------------------
echo ""
echo "==> Importing the Kali archive signing key..."
if ! fetch_url "${KEY_URL}" - | gpg --import - 2>&1; then
  echo "    archive.kali.org failed, trying ${KEYSERVER}..."
  gpg --keyserver "${KEYSERVER}" --recv-key "${EXPECTED_FINGERPRINT}"
fi

if gpg --fingerprint "${EXPECTED_FINGERPRINT}" >/dev/null 2>&1; then
  gpg --fingerprint "${EXPECTED_FINGERPRINT}"
  echo "  [OK] Key ${EXPECTED_FINGERPRINT} is in the keyring."
else
  echo "  [WARN] No key with the expected fingerprint ${EXPECTED_FINGERPRINT} was imported."
  echo "         Kali may have rotated its key: compare with the official Kali download page."
fi

# --- 2. Signature of SHA256SUMS -------------------------------------------------
echo ""
echo "==> Downloading SHA256SUMS and SHA256SUMS.gpg..."
rm -f SHA256SUMS SHA256SUMS.gpg                  # never verify against a stale list
fetch_url "${RELEASE_URL}/SHA256SUMS" SHA256SUMS
fetch_url "${RELEASE_URL}/SHA256SUMS.gpg" SHA256SUMS.gpg

echo ""
echo "==> Verifying the GPG signature of SHA256SUMS..."
GPG_STATUS=$(gpg --status-fd 1 --verify SHA256SUMS.gpg SHA256SUMS 2>/dev/null || true)
gpg --verify SHA256SUMS.gpg SHA256SUMS 2>&1 || true

if ! echo "${GPG_STATUS}" | grep -q '^\[GNUPG:\] GOODSIG'; then
  echo ""
  echo "ERROR: no \"Good signature\" on SHA256SUMS. Do not use this image."
  exit 1
fi

# VALIDSIG's last field is the primary key fingerprint: the signer must be the expected key
SIGNER=$(echo "${GPG_STATUS}" | awk '/^\[GNUPG:\] VALIDSIG/ {print $NF}')
if [[ "${SIGNER}" == "${EXPECTED_FINGERPRINT}" ]]; then
  echo "  [OK] Good signature from key ${SIGNER}"
else
  echo "  [WARN] Good signature, but the key fingerprint differs:"
  echo "         Got:      ${SIGNER:-unknown}"
  echo "         Expected: ${EXPECTED_FINGERPRINT}"
  echo "  Verify manually on the official Kali download page before using the image."
fi

# --- 3. Image + SHA256 ----------------------------------------------------------
if ! grep -q " \*\?${IMAGE}\$" SHA256SUMS; then
  echo "ERROR: ${IMAGE} is not listed in SHA256SUMS."
  exit 1
fi

echo ""
# A complete, valid copy from an earlier run: don't download it again
if [[ -f "${IMAGE}" ]] && grep " \*\?${IMAGE}\$" SHA256SUMS | sha256sum -c --status - 2>/dev/null; then
  echo "==> ${IMAGE} is already here and matches SHA256SUMS: skipping the download."
else
  echo "==> Downloading ${IMAGE} (several GB; re-run to resume if interrupted)..."
  fetch_url "${RELEASE_URL}/${IMAGE}" "${IMAGE}"
fi

echo ""
echo "==> Verifying SHA256..."
if grep " \*\?${IMAGE}\$" SHA256SUMS | sha256sum -c -; then
  echo "  [OK] SHA256 matches the signed SHA256SUMS."
else
  echo ""
  echo "ERROR: SHA256 mismatch. The download is corrupt or has been tampered with. Do not use it."
  echo "       Delete ${IMAGE} and run the script again."
  exit 1
fi

echo ""
echo "All checks passed. Image is ready: $(pwd)/${IMAGE}"
echo "Keep SHA256SUMS and SHA256SUMS.gpg as a record of the version used."
echo "Next step: bash 5.kali-vbox-create.sh   (guide: docs/install/kali-install-[upm-server-virtualbox].md)"
