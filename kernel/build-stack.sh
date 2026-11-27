#!/bin/sh
# build-stack.sh SRC  — build Renku's network stack add-on in a Haiku/Renku guest
# without jam, with the flags jam's KernelAddon uses on x86_64
# (build/jam/ArchitectureRules, KernelRules). SRC is a (sparse) RenkuOS/Source
# checkout at the guest's own revision; output: SRC/out/stack.
set -eu
SRC=$1
S=$SRC/src/add-ons/kernel/network/stack
H=$SRC/headers
OUT=$SRC/out; mkdir -p "$OUT"
GLUE=$(dirname "$(gcc -print-file-name=crtbeginS.o)")
INC="-I$S -I$H/private/kernel -I$H/private/kernel/arch/x86 -I$H/private/kernel/boot/platform/efi
 -I$H/private/libroot -I$H/private/shared -I$H/private/system -I$H/private/system/arch/x86_64
 -I$H/private/net -I$H/private -I$H/os -I$H/os/kernel -I$H/os/drivers -I$H/os/support -I$H/os/storage
 -I$H/os/app -I$H/os/net -I$H/posix -I$SRC/build/config_headers -I$H/config -I$H/private/kernel/util"
FLAGS="-O2 -ffreestanding -finline -fno-semantic-interposition -fno-tree-vectorize
 -mno-red-zone -fno-omit-frame-pointer -D_KERNEL_MODE -D_COMPAT_MODE -Wall -Wno-multichar"
OBJS=
for f in ancillary_data datalink device_interfaces domains interfaces net_buffer \
		net_socket notifications link routes stack stack_interface utility net_filter; do
	[ -f "$S/$f.cpp" ] || continue
	g++ $FLAGS -fno-exceptions -fno-use-cxa-atexit -fno-rtti $INC -c "$S/$f.cpp" -o "$OUT/$f.o"
	OBJS="$OBJS $OUT/$f.o"
done
gcc -shared -nostdlib -Wl,--no-undefined -Wl,-soname=stack -Wl,-Bsymbolic-functions \
	-Wl,--hash-style=sysv -Wl,-z,max-page-size=0x1000 \
	"$GLUE/crtbeginS.o" $OBJS /boot/system/develop/lib/_KERNEL_ "$GLUE/crtendS.o" -o "$OUT/stack"
echo "built $OUT/stack"
