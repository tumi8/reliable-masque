#!/usr/bin/env bash
killall masque-client
killall masque-server
killall quiche-server
killall tun_test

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

echo creating download file
# rm -rf $HOME/tmp/www
# mkdir -p ~/tmp/www
# touch ~/tmp/www/1G
# shred -n 1 -s 1G ~/tmp/www/1G

echo starting client and server
server_perf_file=$output_dir/server_perf.out
client_perf_file=$output_dir/client_perf.out

# perf record -F 99 -a -g --call-graph "dwarf,16384" -o $server_perf_file target/release/masque-server &
# server_pid=$!

# sleep to wait for server to start

# perf record -F 99 -a -g --call-graph "dwarf,16384" -o $client_perf_file -- target/release/masque-client -p https://127.0.0.1:4433 connect-ip &
# client_pid=$!

rm -rf $HOME/tmp/qlog/*
mkdir $HOME/tmp/qlog
export RUST_LOG=info
# export QLOGDIR=$HOME/tmp/qlog
target/release/masque-server --no-retry 2>/dev/null &
target/release/masque-server --no-retry 2>/dev/null &
target/release/masque-server --no-retry 2>/dev/null &
target/release/masque-server --no-retry 2>/dev/null &
echo finished starting masque servers

echo starting server
target/release/quiche-server --no-retry --cert cert.crt --key cert.key --listen 0.0.0.0:5443 --root ~/tmp/www &
# target/release/masque-server &
# target/release/masque-server &
echo starting quiche client
target/release/quiche-client --no-verify https://127.0.0.1:5443/1G >/dev/null
echo starting client
target/release/masque-client -p https://127.0.0.1:4433 -q normal http3-get https://127.0.0.1:5443/1G >/dev/null
# 777478408
# 724182508
# 733248264

# target/release/tun_test -r 127.0.0.1:37001 -e &
# target/release/tun_test -t 70.0.0.2 -u 37001 -r 127.0.0.1:37000 -d tun_client -e &
# 1720449052
# 1724426872
# 1743212744

# sudo perf record -F 99 -a -g -o $server_perf_file -p $server_pid &
# sudo perf record -F 99 -a -g -o $client_perf_file -p $client_pid &

# while [ $(ip tuntap | grep tun_client | wc -l) -eq 0 ]; do
# 	echo waiting for tun_client to be created
# 	sleep 0.1
# done

# start iperf3 server ahead of time
# echo starting iperf3
# iperf3 -s -1 -J >"$output_dir/server_iperf.json" &
# echo starting iperf3 client
# iperf3 -J -c 10.0.0.34 --bind-dev tun_client >$output_dir/client_iperf.json
# exit code of previous command
if [ $? -ne 0 ]; then
	echo iperf3 failed
	killall masque-client
	killall masque-server
	killall tun_test
	killall iperf3
	exit 1
fi

echo finished performance measurement!
killall masque-client
killall masque-server
jq '.end.sum_received.bytes' <$output_dir/client_iperf.json
exit 0
echo waiting for perf to finish...
wait

user=$(whoami)
sudo chown -R $user:$user $output_dir
echo creating flamegraphs...

wget --output-document /tmp/stackcollaps-perf.pl https://raw.githubusercontent.com/brendangregg/FlameGraph/master/stackcollapse-perf.pl
wget --output-document /tmp/flamegraph.pl https://raw.githubusercontent.com/brendangregg/FlameGraph/master/flamegraph.pl
chmod +x /tmp/stackcollaps-perf.pl
chmod +x /tmp/flamegraph.pl
perf script -i $server_perf_file | /tmp/stackcollaps-perf.pl >$server_perf_file.folded
perf script -i $client_perf_file | /tmp/stackcollaps-perf.pl >$client_perf_file.folded
/tmp/flamegraph.pl $server_perf_file.folded >$output_dir/server_perf.svg &
/tmp/flamegraph.pl $client_perf_file.folded >$output_dir/client_perf.svg &
wait
echo finished
firefox $output_dir/server_perf.svg $output_dir/client_perf.svg
