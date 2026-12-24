#!/bin/bash
# usage: cross.sh windows|macos check|clippy|build ARGS...   compile for another system (cargo in the current checkout)
export PATH=$HOME/.cargo/bin:$PATH
bin=$HOME/.cache/akdbx-rs-ref/zigbin; mkdir -p "$bin"
case $1 in windows) target=x86_64-pc-windows-gnu zt=x86_64-windows-gnu;; macos) target=aarch64-apple-darwin zt=aarch64-macos;; esac
verb=$2; shift 2
printf '#!/bin/bash\nargs=(); skip=0\nfor a in "$@"; do case $a in --target=*|-arch|arm64|-mmacosx-version-min=*) ;; *) args+=("$a");; esac; done\nexec %s -m ziglang cc -target %s "${args[@]}"\n' "$HOME/.cache/akdbx-rs-ref/zig/bin/python" "$zt" > "$bin/cc-$zt"
printf '#!/bin/bash\nexec %s -m ziglang ar "$@"\n' "$HOME/.cache/akdbx-rs-ref/zig/bin/python" > "$bin/ar"
chmod +x "$bin"/*
u=${target//-/_}
export "CC_$u=$bin/cc-$zt" "AR_$u=$bin/ar" "CARGO_TARGET_$(echo $u | tr a-z A-Z)_LINKER=$bin/cc-$zt"
exec cargo "$verb" --target $target "$@"
