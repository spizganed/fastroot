#!/data/data/com.termux/files/usr/bin/sh
# fastroot for Termux in one line (after the public release):
#   curl -fsSL https://raw.githubusercontent.com/spizganed/fastroot/main/termux/install.sh | sh
# It puts libfastroot.so and fastroot-launch in $PREFIX/lib/fastroot and fastroot-proot in $PREFIX/bin, and sets
# PD_PROOT_BIN in the shell start files: proot-distro then runs fastroot in place of proot. proot stays installed.
# Undo: sh install.sh --remove
set -eu
URL=${FASTROOT_URL:-https://github.com/spizganed/fastroot/releases/latest/download}
P=${PREFIX:?run this in Termux}
LINE='export PD_PROOT_BIN=$PREFIX/bin/fastroot-proot'
RCS="$HOME/.bashrc $HOME/.zshrc"
FISH="$HOME/.config/fish/conf.d/fastroot.fish"

if [ "${1:-}" = --remove ]; then
  rm -rf "$P/lib/fastroot" "$P/bin/fastroot-proot" "$FISH"
  for f in $RCS; do [ -f "$f" ] && sed -i '/PD_PROOT_BIN=.*fastroot-proot/d' "$f"; done
  echo "fastroot removed. proot-distro uses proot again (open a new shell)."
  exit
fi

[ "$(uname -m)" = aarch64 ] || { echo "fastroot needs an arm64 phone (aarch64)." >&2; exit 1; }
command -v proot-distro >/dev/null || pkg install -y proot-distro
mkdir -p "$P/lib/fastroot"
# The files of the release, checked against its SHA256SUMS before any of them is put in place.
T=$(mktemp -d)
for f in libfastroot.so fastroot-launch fastroot-proot SHA256SUMS; do curl -fsSL -o "$T/$f" "$URL/$f"; done
(cd "$T" && sha256sum -c --quiet SHA256SUMS) || { echo "fastroot: a download does not match SHA256SUMS. Nothing changed." >&2; rm -rf "$T"; exit 1; }
mv "$T/libfastroot.so" "$T/fastroot-launch" "$P/lib/fastroot/"
mv "$T/fastroot-proot" "$P/bin/fastroot-proot"
rm -rf "$T"
chmod 700 "$P/lib/fastroot/fastroot-launch" "$P/bin/fastroot-proot"
for f in $RCS; do
  [ -f "$f" ] || [ "$f" = "$HOME/.bashrc" ] || continue
  grep -q 'fastroot-proot' "$f" 2>/dev/null || echo "$LINE" >> "$f"
done
if command -v fish >/dev/null; then mkdir -p "${FISH%/*}"; echo 'set -gx PD_PROOT_BIN $PREFIX/bin/fastroot-proot' > "$FISH"; fi
echo "fastroot installed. Open a new shell, then: proot-distro login ubuntu"
echo "Ubuntu, Debian, Arch and Fedora run under fastroot. Alpine (musl) does not run."
