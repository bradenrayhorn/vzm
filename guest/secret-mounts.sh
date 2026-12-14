#!/usr/bin/env bash
set -euo pipefail
set +x
export LC_ALL=C
umask 077

fail() {
    printf 'vzm secret mounts: %s\n' "$*" >&2
    exit 1
}

valid_component() {
    [[ $1 =~ ^[A-Za-z0-9._-]{1,128}$ && $1 != . && $1 != .. ]]
}

link_secret() {
    local destination=$1 target=$2 path part existing
    [[ $destination == '~/'* && ${#destination} -le 512 ]] || fail 'expected a home-relative path'
    path=${destination:2}
    cd -P -- "$HOME"
    while [[ $path == */* ]]; do
        part=${path%%/*}
        path=${path#*/}
        valid_component "$part" || fail 'invalid destination component'
        [[ ! -L $part ]] || fail "symlink parent in $destination"
        [[ -d $part ]] || mkdir -m 0700 -- "$part"
        cd -P -- "./$part"
    done
    valid_component "$path" || fail 'invalid destination filename'
    if [[ -L $path ]] && IFS= read -r -d '' existing < <(readlink -z -- "$path") && [[ $existing == "$target" ]]; then
        return
    fi
    ln -sT -- "$target" "$path" || fail "refusing to replace existing config at $destination"
}

install_secrets() (
    user=$1 mount_dir=$2
    uid=$(id -u -- "$user")
    gid=$(id -g -- "$user")
    [[ $uid != 0 ]] || fail 'expected a non-root guest user'

    # Bash keeps the two ends of socat's stdio separate, so we can acknowledge on the same vsock.
    # The host only accepts port 953, which requires CAP_NET_BIND_SERVICE on Linux.
    coproc VSOCK { exec socat -T 35 STDIO VSOCK-CONNECT:2:3133,bind=:953,retry=15,interval=1; }
    from_host=${VSOCK[0]:-}
    to_host=${VSOCK[1]:-}
    bridge_pid=${VSOCK_PID:-}
    [[ -n $from_host && -n $to_host && -n $bridge_pid ]] || fail 'could not start the vsock connection'
    made_dir=0 mounted=0 ready=0
    trap '' PIPE
    cleanup() {
        if (( !ready )); then
            if (( mounted )); then umount -- "$mount_dir" || true; fi
            if (( made_dir )); then rmdir -- "$mount_dir" || true; fi
            printf '\000' >&"$to_host" || true
        fi
        exec {to_host}>&-
        wait "$bridge_pid" || true
    }
    trap cleanup EXIT

    mkdir -m 0700 -- "$mount_dir"
    made_dir=1
    mount -t tmpfs -o noswap,nosuid,nodev,noexec,mode=0700,size=1M,nr_inodes=64 vzm-secrets "$mount_dir"
    mounted=1

    count=0 total=0
    aliases=()
    while true; do
        IFS= read -r -t 20 -n 642 header <&"$from_host" || fail 'incomplete secret bundle'
        [[ -n $header ]] || break
        [[ ${#header} -lt 642 && $header == *$'\t'* ]] || fail 'invalid secret header'
        name=${header%%$'\t'*}
        destination=${header#*$'\t'}
        [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail 'invalid file secret name'
        file=$mount_dir/$name
        [[ ! -e $file ]] || fail 'duplicate file secret name'
        (( ++count <= 32 )) || fail 'too many file secrets'

        # 64 KiB of bytes needs at most 87,384 base64 characters.
        IFS= read -r -t 20 -n 87385 encoded <&"$from_host" || fail 'incomplete file secret'
        [[ -n $encoded && ${#encoded} -lt 87385 ]] || fail 'invalid file secret size'
        printf '%s' "$encoded" | base64 --decode > "$file" || fail 'invalid file secret encoding'
        unset encoded
        size=$(stat -c %s -- "$file")
        (( size > 0 && size <= 65536 && (total += size) <= 262144 )) || fail 'secret size limit exceeded'
        chmod 0400 -- "$file"
        chown -- "$uid:$gid" "$file"
        if [[ -n $destination ]]; then aliases+=("$destination" "$file"); fi
    done
    (( count > 0 )) || fail 'empty secret bundle'

    chmod 0500 -- "$mount_dir"
    chown -- "$uid:$gid" "$mount_dir"
    mount -o remount,ro,noswap,nosuid,nodev,noexec "$mount_dir"
    for (( i=0; i<${#aliases[@]}; i+=2 )); do
        runuser -u "$user" -- "$BASH" "$0" --link "${aliases[i]}" "${aliases[i+1]}"
    done
    printf '\001' >&"$to_host"
    ready=1
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    if [[ $1 == --link ]]; then
        link_secret "$2" "$3"
    else
        install_secrets "$1" /secrets
    fi
fi
