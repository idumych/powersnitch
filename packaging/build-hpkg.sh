#!/bin/sh
# build-hpkg.sh — builds powersnitch-<version>-<revision>-<arch>.hpkg on
# Haiku/Renku (from the beos-app-platforms template, with the server, pscli
# and the launch_daemon job added).
#
#   sh packaging/build-hpkg.sh        (from the project root)
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
. ./haiku-app.env

ARCH=$(getarch)
OUT="$ROOT/${APP_CMD}-${VERSION}-${REVISION}-${ARCH}.hpkg"

for tool in rc xres mimeset package getarch linkcatkeys; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "build-hpkg: '$tool' not found (pkgman install haiku_devel)" >&2; exit 1; }
done

# 1. Build. Strip at link time: xres appends the resources after the ELF
#    data, so stripping afterwards would cut them off.
make clean >/dev/null
make LDFLAGS="${LDFLAGS:-} -s"

# 2. Package tree, relative to /boot/system
PKG="$ROOT/obj/hpkg"
rm -rf "$PKG"
mkdir -p "$PKG/apps" "$PKG/bin" "$PKG/servers" "$PKG/data/user_launch" \
	"$PKG/data/deskbar/menu/Applications" "$PKG/documentation/packages/$APP_CMD"
cp build/PowerSnitch "$PKG/apps/PowerSnitch"
cp build/powersnitch_server "$PKG/servers/powersnitch_server"
cp build/pscli "$PKG/bin/pscli"
for f in "$PKG/apps/PowerSnitch" "$PKG/servers/powersnitch_server" "$PKG/bin/pscli"; do
	mimeset -f "$f"
done
ln -s "../apps/PowerSnitch" "$PKG/bin/$APP_CMD"
cp packaging/powersnitch.launch "$PKG/data/user_launch/powersnitch"
ln -s "../../../../apps/PowerSnitch" \
	"$PKG/data/deskbar/menu/Applications/$DESKBAR_NAME"
cp README.md LICENSE docs/*.md "$PKG/documentation/packages/$APP_CMD/"

# 3. .PackageInfo
DESC=$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e '2,$s/^/\t/' "$DESCRIPTION_FILE")
cat > "$PKG/.PackageInfo" <<INFO
name			$APP_CMD
version			$VERSION-$REVISION
architecture	$ARCH
summary			"$SUMMARY"
description		"$DESC"
packager		"$PACKAGER"
vendor			"$APP_NAME"
copyrights		{
	"$COPYRIGHT"
	"2026 MatzeRunner8 (SnitchBox)"
}
licenses		{
	"$LICENSE_NAME"
}
urls			{
	"$HOMEPAGE"
}
provides		{
	$APP_CMD = $VERSION
	app:$APP_NAME = $VERSION
	cmd:$APP_CMD
	cmd:pscli
}
requires		{
	haiku >= r1~beta6
	net_policy >= 2
}
INFO

# 4. Package
rm -f "$OUT"
package create -C "$PKG" "$OUT"
package list -i "$OUT" >/dev/null
echo "Built $OUT"
