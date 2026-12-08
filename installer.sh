#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail

readonly REPO_URL="https://github.com/Gtajisan/FARHAN-Shot.git"
readonly INSTALL_DIR="${HOME}/FARHAN-Shot"

log() { printf '[%s] %s\n' "$1" "$2"; }
fail() { log "error" "$2"; exit "${1:-1}"; }

if [[ -z "${PREFIX:-}" || "${PREFIX}" != /data/data/com.termux/files/usr ]]; then
    fail 1 "Run this installer inside Termux."
fi

command -v pkg >/dev/null 2>&1 || fail 1 "Termux package manager (pkg) was not found."

log info "Updating Termux packages"
pkg update -y
pkg install -y root-repo
pkg install -y git python tsu wpa-supplicant iw pixiewps

if [[ -d "${INSTALL_DIR}/.git" ]]; then
    log info "Updating existing checkout"
    git -C "${INSTALL_DIR}" pull --ff-only
elif [[ -e "${INSTALL_DIR}" ]]; then
    fail 1 "${INSTALL_DIR} exists but is not a Git checkout. Move it or choose another path."
else
    log info "Cloning FARHAN-Shot"
    git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
fi

cd "${INSTALL_DIR}"
python setup.py install

log info "Installation complete"
log info "Run FARHAN-Shot --help to verify the launcher."
