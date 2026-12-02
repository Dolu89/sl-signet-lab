#!/bin/sh
# Starts bitcoin-node on a private, permissionless signet and makes sure the
# lab wallet exists. Settings come from environment variables (see compose).
set -eu

: "${SIGNET_CHALLENGE:=51}"      # 51 = OP_TRUE: anyone may mine, no block signature
: "${RPC_USER:=lab}"
: "${RPC_PASSWORD:=lab}"
: "${RPC_PORT:=38332}"
: "${WALLET_NAME:=lab}"

CONF=/data/bitcoin.conf
if [ ! -f "$CONF" ]; then
    cat > "$CONF" <<EOF
# Generated on first start by entrypoint.sh. Edit freely, it is kept.
signet=1

[signet]
signetchallenge=${SIGNET_CHALLENGE}
# This chain has no peers and long idle periods: never fall back into
# initial block download, or the node would stop serving block templates.
maxtipage=2000000000
listen=0
dnsseed=0
fixedseeds=0

server=1
rpcbind=0.0.0.0
rpcallowip=0.0.0.0/0
rpcport=${RPC_PORT}
rpcuser=${RPC_USER}
rpcpassword=${RPC_PASSWORD}
txindex=1
fallbackfee=0.0002

# Mining IPC socket shared with sl-server through the "ipc" volume.
ipcbind=unix:/ipc/node.sock
debug=mining
printtoconsole=1
EOF
fi

# A socket file left by an unclean shutdown would make the bind fail.
rm -f /ipc/node.sock

# Create (first run) or load the lab wallet once RPC answers. It provides the
# payout addresses of the simulated miners and can hold the NerdMiner's.
(
    i=0
    while [ $i -lt 180 ]; do
        if bitcoin-cli -datadir=/data getblockchaininfo >/dev/null 2>&1; then
            if bitcoin-cli -datadir=/data listwallets | grep -q "\"${WALLET_NAME}\""; then exit 0; fi
            bitcoin-cli -datadir=/data loadwallet "${WALLET_NAME}" >/dev/null 2>&1 ||
                bitcoin-cli -datadir=/data -named createwallet wallet_name="${WALLET_NAME}" load_on_startup=true >/dev/null &&
                echo "entrypoint: wallet '${WALLET_NAME}' ready"
            exit 0
        fi
        i=$((i + 1))
        sleep 1
    done
    echo "entrypoint: RPC did not come up, wallet not created" >&2
) &

exec bitcoin-node -datadir=/data "$@"
