#!/usr/bin/env bash
killall masque-client
killall masque-server
killall tun_test
killall quiche-server

# check if first argument exists. if not set output_dir to 'results'
output_dir=${1:-results}

sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
sudo sysctl -w net.ipv4.conf.all.accept_local=1
sudo sysctl -w kernel/perf_event_paranoid=-1

cargo build --release

sudo setcap 'CAP_NET_ADMIN=+eip' target/release/masque-server
sudo setcap 'CAP_NET_ADMIN=+eip' target/release/masque-client
sudo setcap 'CAP_NET_ADMIN=+eip' target/release/tun_test

mkdir -p /tmp/www
mkdir -p /tmp/download
rm /tmp/download/*
rm /tmp/www/*
touch /tmp/www/large && shred -n 1 -s 1G /tmp/www/large

echo starting client and server
masque_perf_file=$output_dir/h3masque_perf.out
client_perf_file=$output_dir/h3client_perf.out

target/release/quiche-server --cert ./cert.crt --key ./cert.key --root /tmp/www &
target/release/masque-server &
target/release/masque-server &

export RUST_LOG=info
# export QLOGDIR=$output_dir
# echo starting quiche
# perf record -F 99 -a -g -o $client_perf_file -- target/release/quiche-client --no-verify https://127.0.0.1:4433/large >/tmp/download/large
echo starting masque
perf record -F 99 -a -g -o $masque_perf_file -- target/release/masque-client -p https://127.0.0.1:4434 -l http3-get https://127.0.0.1:4433/large >/tmp/download/large_masque
killall quiche-server
user=$(whoami)
sudo chown -R $user:$user $output_dir
echo creating flamegraphs...

wget --output-document /tmp/stackcollaps-perf.pl https://raw.githubusercontent.com/brendangregg/FlameGraph/master/stackcollapse-perf.pl
wget --output-document /tmp/flamegraph.pl https://raw.githubusercontent.com/brendangregg/FlameGraph/master/flamegraph.pl
chmod +x /tmp/stackcollaps-perf.pl
chmod +x /tmp/flamegraph.pl
echo running perf script masque
perf script -i $masque_perf_file | /tmp/stackcollaps-perf.pl >$masque_perf_file.folded
echo running perf script quiche
perf script -i $client_perf_file | /tmp/stackcollaps-perf.pl >$client_perf_file.folded
echo generate flamegraph
/tmp/flamegraph.pl $masque_perf_file.folded >$output_dir/masque_perf.svg &
/tmp/flamegraph.pl $client_perf_file.folded >$output_dir/client_perf.svg &
echo finished
