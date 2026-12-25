#!/bin/bash

set -e
set -u

CC_PARAMS=(
    --param max-pending-list-length=512 #256
    --param max-gcse-memory=2097152
    --param max-modulo-backtrack-attempts=8192
    --param max-store-chains-to-track=16384
    --param max-stores-to-track=20000
    --param max-stores-to-merge=20000
    --param dse-max-object-size=4096 # Because local stack objects almost never exceed 2048 bytes—let alone 4096 bytes
    --param dse-max-alias-queries-per-store=32768
    --param vect-max-layout-candidates=8192
  # --param vect-max-version-for-alignment-checks=8
    --param max-iterations-to-track=22000
    --param tracer-max-code-growth=300
)

case "$(pwd) ${*}" in

    # THERE'S NO POINT ON OPTIMIZING IF THE BUILD WON'T FINISH IN THIS CENTURY
    *amdgpu*) : ;;
    *drivers/gpu/drm/amd/*) : ;;

    # crypto
    # lib/crypto
    # lib/zstd
    # drivers/crypto
    # drivers/net/wireguard
    # drivers/net/xgw
    # drivers/net/ethernet/realtek
    # drivers/net/wireless/realtek
    *maple*|*net/core/dev*|*net/core/skbuff*|*net/core/fib_rules*|*net/ipv*|*lib/zstd*|*drivers/net/ethernet/realtek*|*drivers/net/wireless/realtek*|*drivers/net/xgw*|*wireguard*|*crypto/*)
        CC_PARAMS=(
            --param max-pending-list-length=512 #256
            --param max-gcse-memory=2097152
            --param max-modulo-backtrack-attempts=32768
            --param max-store-chains-to-track=32768
            --param max-stores-to-track=88000
            --param max-stores-to-merge=32768
            --param dse-max-object-size=4096
            --param dse-max-alias-queries-per-store=32768
            --param vect-max-layout-candidates=88000
          # --param vect-max-version-for-alignment-checks=8
            --param max-iterations-to-track=32768
            --param tracer-max-code-growth=1000
            --param max-inline-insns-single=65536
            --param inline-unit-growth=50 #8192
            #  gcc --help=params
            #--param ipa-cp-unit-growth=50
            # --param ipcp-unit-growth=50 # The default value is 10 which limits unit growth to 1.1 times the original size.
        )
    ;;

esac

#
CC_PARAMS+=(-Wno-constant-logical-operand)

exec /x86_64-x-linux-musl/bin/x86_64-x-linux-musl-gcc "${CC_PARAMS[@]}" "${@}"

# find . -type f -iname '*.o' -printf '%s %p\n' | sort -n
