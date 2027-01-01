#!/sbin/sh
set -eu
root=${CRUMPET_STORAGE_ROOT:-}
PATH="${root}/sbin:/sbin:/system/bin:${PATH}"
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "Usage: crumpet-flash.sh TARGET IMAGE [SHA256|--raw]" >&2; exit 2; }
target=$1
image=$2
[ -f "$image" ] || exit 2
head8=$(dd if="$image" bs=8 count=1 2>/dev/null || true)
case "$head8" in
    SANBOOT!|SANIDME!|SANTEE1!)
        echo "Refusing to flash sanitized privacy backup image" >&2; exit 1 ;;
esac
# Also catch shifted SANBOOT!/SANIDME!/SANTEE1! headers after leading 0xFF-wiped bad blocks,
# plus any embedded privacy marker anywhere in the image.
if grep -qa "ECHO_PRIVACY_SANITIZED_DO_NOT_FLASH" "$image"; then
    echo "Refusing to flash sanitized privacy backup image" >&2; exit 1
fi
blk=0
img_bytes=$(wc -c < "$image")
while [ $((blk * 262144)) -lt "$img_bytes" ]; do
    bhead=$(dd if="$image" bs=262144 skip="$blk" count=1 2>/dev/null | dd bs=8 count=1 2>/dev/null || true)
    case "$bhead" in
        SANBOOT!|SANIDME!|SANTEE1!)
            echo "Refusing to flash sanitized privacy backup image" >&2; exit 1 ;;
    esac
    if dd if="$image" bs=262144 skip="$blk" count=1 2>/dev/null | dd bs=4096 count=1 2>/dev/null | tr -d '\377' | grep -q .; then
        break
    fi
    blk=$((blk + 1))
done
mode=${3:-}
if [ "$mode" = --raw ]; then
    case "$target" in boot_a|boot_b|system_a|system_b) ;; *) exit 2 ;; esac
else
    hash=$(sha256sum "$image"); hash=${hash%% *}
    if [ "$#" = 3 ]; then
        [ "${#3}" = 64 ] || exit 2
        case "$3" in *[!0-9a-f]*) exit 2 ;; esac
        [ "$hash" = "$3" ] || { echo "Image SHA256 mismatch" >&2; exit 1; }
    fi
fi

case "$target" in
    boot_a|boot_b|system_a|system_b)
        slot=$("${root}/sbin/crumpet-active-slot.sh")
slot="_${slot}"
        case "$slot" in _a|_b) ;; *) echo "Unknown active slot" >&2; exit 1 ;; esac
        [ "_${target##*_}" != "$slot" ] || { echo "Refusing to overwrite active slot" >&2; exit 1; }
        ;;
    userdata|cache) ;;
    *) echo "Unsupported image target" >&2; exit 2 ;;
esac

case "$target" in
    boot_a|boot_b)
        if [ "$mode" != --raw ]; then
            [ "$(dd if="$image" bs=8 count=1 2>/dev/null)" = 'ANDROID!' ] || { echo "Not an Android boot image" >&2; exit 1; }
        fi
        bytes=$(wc -c < "$image")
        [ "$bytes" -ge 2048 ] && [ "$bytes" -le 15990784 ] || exit 1
        device=$(readlink -f "${root}/dev/crumpet/mtd/${target}")
        [ "$(cat "${root}/sys/class/mtd/${device##*/}/name")" = "$target" ] || { echo "MTD alias points to another partition" >&2; exit 1; }
        "${root}/sbin/crumpet-mtd" write-logical "$device" "$image"
        ;;
    *)
        device=$(readlink -f "${root}/dev/crumpet/ubi/${target}")
        [ "$(cat "${root}/sys/class/ubi/${device##*/}/name")" = "$target" ] || { echo "UBI alias points to another volume" >&2; exit 1; }
        "${root}/sbin/crumpet-ubi" update "$device" "$image"
        ;;
esac
if [ "$mode" = --raw ]; then
    echo "$target: device readback verified"
else
    echo "$target: source SHA256 $hash; device readback verified"
fi
