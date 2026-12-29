#!/data/data/com.termux/files/usr/bin/sh
# sidepod for Termux in one line:
#   curl -fsSL https://raw.githubusercontent.com/spizganed/sidepod/main/termux/install.sh | sh
# It puts libsidepod.so and sidepod-launch in $PREFIX/lib/sidepod and sidepod-proot in $PREFIX/bin, and sets
# PD_PROOT_BIN in the shell start files: proot-distro then runs sidepod in place of proot. proot stays installed.
# Undo: sh install.sh --remove
# Until 0.2 the name was fastroot. An old install moves to the new names; the Linux systems stay as they are.
set -eu
URL=${SIDEPOD_URL:-https://github.com/spizganed/sidepod/releases/latest/download}
P=${PREFIX:?run this in Termux}
LINE='export PD_PROOT_BIN=$PREFIX/bin/sidepod-proot'
RCS="$HOME/.bashrc $HOME/.zshrc"
FISH="$HOME/.config/fish/conf.d/sidepod.fish"

if [ "${1:-}" = --remove ]; then
  rm -rf "$P/lib/sidepod" "$P/bin/sidepod-proot" "$FISH" "$P/lib/fastroot" "$P/bin/fastroot-proot" "${FISH%/*}/fastroot.fish"
  for f in $RCS; do [ -f "$f" ] && sed -i --follow-symlinks -E '/PD_PROOT_BIN=.*(sidepod|fastroot)-proot/d' "$f"; done
  echo "sidepod removed. proot-distro uses proot again (open a new shell)."
  exit
fi

[ "$(uname -m)" = aarch64 ] || { echo "sidepod needs an arm64 phone (aarch64)." >&2; exit 1; }
command -v proot-distro >/dev/null || pkg install -y proot-distro
mkdir -p "$P/lib/sidepod"
# The files of the release, checked against its SHA256SUMS before any of them is put in place.
T=$(mktemp -d)
for f in libsidepod.so sidepod-launch sidepod-proot SHA256SUMS; do curl -fsSL -o "$T/$f" "$URL/$f"; done
(cd "$T" && sha256sum -c --quiet SHA256SUMS) || { echo "sidepod: a download does not match SHA256SUMS. Nothing changed." >&2; rm -rf "$T"; exit 1; }
mv "$T/libsidepod.so" "$T/sidepod-launch" "$P/lib/sidepod/"
mv "$T/sidepod-proot" "$P/bin/sidepod-proot"
rm -rf "$T"
chmod 700 "$P/lib/sidepod/sidepod-launch" "$P/bin/sidepod-proot"
# The old install. A shell that is open and scripts of the user name fastroot-proot: it stays as a link. The programs of a system that runs
# start each new program with the old launcher: links lead them to the new one (it reads the old variables), and the next install deletes them.
if [ -e "$P/bin/fastroot-proot" ]; then ln -sf sidepod-proot "$P/bin/fastroot-proot"; fi
if [ -d "$P/lib/fastroot" ]; then
  if ls -l /proc/[0-9]*/exe 2>/dev/null | grep -Eq '/(fastroot|sidepod)-launch'; then
    ln -sf ../sidepod/sidepod-launch "$P/lib/fastroot/fastroot-launch"; ln -sf ../sidepod/libsidepod.so "$P/lib/fastroot/libfastroot.so"
  else rm -rf "$P/lib/fastroot"; fi
fi
rm -f "${FISH%/*}/fastroot.fish"
for f in $RCS; do [ -f "$f" ] && sed -i --follow-symlinks '/PD_PROOT_BIN=/s/fastroot-proot/sidepod-proot/' "$f"; done
for f in $RCS; do
  [ -f "$f" ] || [ "$f" = "$HOME/.bashrc" ] || continue
  grep -q 'sidepod-proot' "$f" 2>/dev/null || echo "$LINE" >> "$f"
done
if command -v fish >/dev/null; then mkdir -p "${FISH%/*}"; echo 'set -gx PD_PROOT_BIN $PREFIX/bin/sidepod-proot' > "$FISH"; fi
echo "sidepod installed. Open a new shell, then: proot-distro login ubuntu"
echo "Ubuntu, Debian, Arch and Fedora run under sidepod. Alpine (musl) does not run."
