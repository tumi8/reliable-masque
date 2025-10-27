#!/usr/bin/env python3
import argparse

from pyroute2 import IPRoute, netns, NetNS

import subprocess
import contextlib
import atexit
import time
import signal
from enum import IntEnum, auto
import pathlib
import os
import json

import numpy as np

import csv

class DuT(IntEnum):
    wireguard = auto()
    openvpn_udp = auto()
    openvpn_tcp = auto()
    datagrams = auto()
    streams = auto()
    fec = auto()
    multipath = auto()
    masque_paths = auto()

class PathSegment(IntEnum):
    first_direct = auto()
    second_direct = auto()
    first_masque = auto()
    second_masque = auto()
    masque_server = auto()

class PathImpairments(IntEnum):
    normal = auto()
    bottleneck = auto()
    random_loss = auto()
    burst_loss = auto()
    high_delay = auto()

    @property
    def netem_config(self):
        match self:
            case PathImpairments.normal:
                return "delay 25ms"
            case PathImpairments.bottleneck:
                return "delay 25ms rate 10mbit"
            case PathImpairments.random_loss:
                return "delay 25ms loss random 1%"
            case PathImpairments.burst_loss:
                return "delay 25ms loss gemodel 0.005 0.25 0.95 0.005"
            case PathImpairments.high_delay:
                return "delay 50ms"
    
def cdf(data):
    dat = np.array(data)
    x, CDF_counts = np.unique(dat, return_counts = True)
    y = np.cumsum(CDF_counts)/np.sum(CDF_counts)
    return [ {'x': x, 'y': y} for x, y in zip(x, y) ]

def get_frame_csv_data(infile):
    delays = []
    dropped = []
    with open(infile) as f:
        reader = csv.DictReader(f)
        for row in reader:
            dropped.append(row['dropped'] == "true")
            if row['dropped'] == "false":
                delays.append(int(row['delay_us']))
    return cdf(delays), dropped

def write_cdf_csv(cdf_data, outfile):
    with open(outfile, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames = ['x', 'y'])
        writer.writeheader()
        for row in cdf_data:
            writer.writerow(row)

def x_tick_value(x):
    return 10.0**x

def x_tick_label(x_offset):
    return 10.0**x_offset

def x_tick_percentile(p):
    return 100.0 - x_tick_value(p) * 100.0

def find_y(vals, ratio):
    for v in vals:
        if v['y'] >= ratio:
            return {
                'y': v['x'],
                'percentile': 1.0 - v['y'],
            }
    return None
            
def hdr(cdf_data, exponent_max=7):
    ret = []
    for i in range(1, exponent_max * 100, 1):
        x_pos = i * 0.01
        x_exponent = -x_pos
        x_tick_val = x_tick_value(x_exponent)
        ratio = 1 - x_tick_val
        x_tick_label = x_tick_percentile(x_exponent)
        plot = find_y(cdf_data, ratio)
        ret.append(
            {
                'x': x_pos,
                'x_tick_val': x_tick_val,
                'x_tick_label': x_tick_label,
                'y': plot['y']
            }
        )
    return ret

def write_hdr_csv(hdr_data, path):
    with open(path, 'w', newline='') as csvfile:
        w = csv.DictWriter(csvfile, fieldnames=['x', 'y', 'x_tick_val', 'x_tick_label'])
        w.writeheader()
        for row in hdr_data:
            w.writerow(row)

def parse_inner_loss_info(outpath):
    ret = {}
    with open(outpath / "vl1_stats.js") as jsonfile:
        data = json.load(jsonfile)
        ret['vl1_rx_pkts'] = data[0]['stats64']['rx']['packets']
        ret['vl1_tx_pkts'] = data[0]['stats64']['tx']['packets']
    with open(outpath / "vr1_stats.js") as jsonfile:
        data = json.load(jsonfile)
        ret['vr1_rx_pkts'] = data[0]['stats64']['rx']['packets']
        ret['vr1_tx_pkts'] = data[0]['stats64']['tx']['packets']
    return ret
        
def write_loss_info(dropped, inner_loss_info, outpath, filename):
    # server ip: 101.1
    # client ip 101.2
    vl1_tx_pkts = int(subprocess.check_output(
        ["tcpdump", "-r", f"{outpath}/vl1.pcap", "--count",  "dst", "host", "192.168.101.1"])
                  .decode("ascii")
                  .split(" ")
                  [0])
    vl1_rx_pkts = int(subprocess.check_output(
        ["tcpdump", "-r", f"{outpath}/vl1.pcap", "--count",  "dst", "host", "192.168.101.2"])
                  .decode("ascii")
                  .split(" ")
                  [0])

    vr1_tx_pkts = int(subprocess.check_output(
        ["tcpdump", "-r", f"{outpath}/vr1.pcap", "--count",  "dst", "host", "192.168.101.2"])
                  .decode("ascii")
                  .split(" ")
                  [0])

    vr1_rx_pkts = int(subprocess.check_output(
        ["tcpdump", "-r", f"{outpath}/vr1.pcap", "--count",  "dst", "host", "192.168.101.1"])
                  .decode("ascii")
                  .split(" ")
                  [0])

    e2e_total = len(dropped)
    e2e_arrived = len(list(filter(lambda x: not x, dropped)))
    e2e_lost = len(list(filter(lambda x: x, dropped)))
    e2e_loss_percentage = (e2e_lost / e2e_total) * 100.0

    inner_lr_loss = (vl1_tx_pkts - vr1_rx_pkts) / vl1_tx_pkts
    inner_rl_loss = (vr1_tx_pkts - vl1_rx_pkts) / vr1_tx_pkts
    
    prefix = str(outpath).replace("/", "-")
    
    with open(outpath / filename, 'w') as f:
        f.write(
            f"""\\def\\e2e-{prefix}-total{{e2e_total}}
\\def\\e2e-{prefix}-arrived{{e2e_arrived}}
\\def\\e2e-{prefix}-lost{{e2e_lost}}
\\def\\e2e-{prefix}-percentage{{e2e_loss_percentage}}
\\def\\vl1-{prefix}-rx-pkts{{vl1_rx_pkts}}
\\def\\vl1-{prefix}-tx-pkts{{vl1_tx_pkts}}
\\def\\vr1-{prefix}-rx-pkts{{vr1_rx_pkts}}
\\def\\vr1-{prefix}-tx-pkts{{vr1_tx_pkts}}
\\def\\inner-{prefix}-lr-loss{{inner_lr_loss}}
\\def\\inner-{prefix}-rl-loss{{inner_rl_loss}}
""")
            
            
class Experiment:
    def __init__(self, outpath, dut, logging, *pathconfigs):
        self.running = True
        print(f"Running experiment with dut {dut.name} and pathconfigs {pathconfigs[0]}")

        self.dut = dut
        self.outpath = outpath
        self.outpath.mkdir(parents=True, exist_ok=True)

        self.pathconfigs = pathconfigs[0]

        if logging:
            masque_prefix = "RUST_LOG=trace "
        else:
            masque_prefix = ""

        match self.dut:
            case DuT.wireguard:
                pass
                
            case DuT.openvpn_udp:
                # set MTU?
                self.server_command = f"ip netns exec server openvpn --dev tun_server --remote 192.168.101.2 1194 udp --topology subnet --ifconfig 192.168.200.1 255.255.255.0 --verb 9 > {self.outpath}/openvpn_server_out 2> {self.outpath}/openvpn_server_err"
                self.client_command = f"ip netns exec client openvpn --dev tun_client  --remote 192.168.101.1 1194 udp --topology subnet --ifconfig 192.168.200.2 255.255.255.0 --verb 9 > {self.outpath}/openvpn_client_out 2> {self.outpath}/openvpn_client_err"
                
            case DuT.openvpn_tcp:
                # set MTU?
                self.server_command = f"ip netns exec server openvpn --proto tcp-server --dev tun_server --remote 192.168.101.2 1194 tcp-server --topology subnet --ifconfig 192.168.200.1 255.255.255.0 --verb 9 > {self.outpath}/openvpn_server_out 2> {self.outpath}/openvpn_server_err"
                self.client_command = f"ip netns exec client openvpn --proto tcp-client --dev tun_client --remote 192.168.101.1 1194 tcp-client --topology subnet --ifconfig 192.168.200.2 255.255.255.0 --verb 9 > {self.outpath}/openvpn_client_out 2> {self.outpath}/openvpn_client_err"
                
            case DuT.datagrams:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run --bin masque-server -- --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.101.1:10443 --ip-addr 192.168.200.1 > {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client cargo run --bin masque-client -- -p https://192.168.101.1:10443 connect-ip 192.168.200.2 > {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"
                
            case DuT.streams:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run --bin masque-server -- --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.101.1:10443 --ip-addr 192.168.200.1 --capsules > {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client cargo run --bin masque-client -- -p https://192.168.101.1:10443 --capsules connect-ip 192.168.200.2 > {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"
                
            case _:
                raise ValueError("not yet implemented")

    def destroy_network(self):
        try:
            netns.remove("server")
            netns.remove("client")
            netns.remove("masque")
        except Exception as e:
            pass
        finally:
            print("Network setup has been cleaned succesfully")

    def create_network(self):
        ip = IPRoute()
        try:
            print("Creating namespaces...")
            netns.create("server")
            netns.create("client")
            netns.create("masque")
            
            for segment, impairment in self.pathconfigs:
                print(f"Creating veth pairs for segment {segment}")
                ip.link("add", ifname=f"vl{segment}", kind="veth", peer=f"vr{segment}")
                
                vl_id = ip.link_lookup(ifname=f"vl{segment}")[0]
                vr_id = ip.link_lookup(ifname=f"vr{segment}")[0]
                match segment:
                    case PathSegment.first_direct | PathSegment.second_direct:
                        print("Moving 'left' interface to namespace client")
                        ip.link("set", index=vl_id, net_ns_fd="client")
                        print("Moving 'right' interface to namespace server")
                        ip.link("set", index=vr_id, net_ns_fd="server")
                        
                        with NetNS("client") as ns:
                            print(f"Bring client interface vl{segment} up")
                            ns.link("set", ifname=f"vl{segment}", state="up")
                            print(f"Set IP addresses to client interface vl{segment}")
                            ns.addr("add", index=vl_id, address=f"192.168.10{segment}.2", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to client interface vl{segment}")
                            # unfortunately pyroute2 does not support all required netem configs (e.g. gemodel)
                            os.system(f"ip netns exec client tc qdisc add dev vl{segment} root netem {impairment.netem_config}")
                            
                        with NetNS("server") as ns:
                            print(f"Bring server interface vr{segment} up")
                            ns.link("set", ifname=f"vr{segment}", state="up")
                            print(f"Set IP addresses to server interface vr{segment}")
                            ns.addr("add", index=vr_id, address=f"192.168.10{segment}.1", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to server interface vr{segment}")
                            os.system(f"ip netns exec server tc qdisc add dev vr{segment} root netem {impairment.netem_config}")
                                                        

                    case PathSegment.first_masque | PathSegment.second_masque:
                        print("Moving 'left' interface to namespace client")
                        ip.link("set", index=vl_id, net_ns_fd="client")
                        print("Moving 'right' interface to namespace masque")
                        ip.link("set", index=vr_id, net_ns_fd="masque")

                        with NetNS("client") as ns:
                            print(f"Bring client interface vl{segment} up")
                            ns.link("set", ifname=f"vl{segment}", state="up")
                            print(f"Set IP addresses to client interface vl{segment}")
                            ns.addr("add", index=vl_id, address=f"192.168.10{segment}.2", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to client interface vl{segment}")
                            os.system(f"ip netns exec client tc qdisc add dev vl{segment} root netem {impairment.netem_config}")

                        with NetNS("masque") as ns:
                            print(f"Bring masuqe interface vr{segment} up")
                            ns.link("set", ifname=f"vr{segment}", state="up")
                            print(f"Set IP addresses to masque interface vr{segment}")
                            ns.addr("add", index=vr_id, address=f"192.168.10{segment}.1", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to masque interface vr{segment}")
                            os.system(f"ip netns exec masque tc qdisc add dev vr{segment} root netem {impairment.netem_config}")

                        
                    case PathSegment.masque_server:
                        print("Moving 'left' interface to namespace masque")
                        ip.link("set", index=vl_id, net_ns_fd="masque")
                        print("Moving 'right' interface to namespace masque")
                        ip.link("set", index=vr_id, net_ns_fd="server")
                        
                        with NetNS("masque") as ns:
                            print(f"Bring masque interface vl{segment} up")
                            ns.link("set", ifname=f"vl{segment}", state="up")
                            print(f"Set IP addresses to masque interface vl{segment}")
                            ns.addr("add", index=vl_id, address=f"192.168.10{segment}.2", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to masque interface vl{segment}")
                            os.system(f"ip netns exec masque tc qdisc add dev vl{segment} root netem {impairment.netem_config}")

                        with NetNS("server") as ns:
                            print(f"Bring server interface vr{segment} up")
                            ns.link("set", ifname=f"vr{segment}", state="up")
                            print(f"Set IP addresses to server interface vr{segment}")
                            ns.addr("add", index=vr_id, address=f"192.168.10{segment}.1", prefixlen=24)
                            print(f"Add netem config {impairment.netem_config} to server interface vr{segment}")
                            os.system(f"ip netns exec server tc qdisc add dev vr{segment} root netem {impairment.netem_config}")

            ip.close()
            print("Done")
        except Exception as e:
            print("Something went wrong, cleaning up")
            print(e)
            self.destroy_network()

        ip.close()
    
    def shutdown(self, *args):
        atexit.unregister(self.shutdown)

        print("Killing iperf3 client and server")
        self.iperf3_client_handle.terminate()
        self.iperf3_client_handle.wait()
        self.iperf3_server_handle.terminate()
        self.iperf3_server_handle.wait()

        print("Killing tcpdump at client and server tun interfaces")
        self.tcpdump_client_handle.terminate()
        self.tcpdump_server_handle.terminate()
        self.tcpdump_client_handle.wait()
        self.tcpdump_server_handle.wait()

        print("Killing tcpdump at vl1 and vr1 interfaces")
        self.tcpdump_vl1_handle.terminate()
        self.tcpdump_vr1_handle.terminate()
        self.tcpdump_vl1_handle.wait()
        self.tcpdump_vr1_handle.wait()
        
        if self.dut == DuT.wireguard:
            print("Deleting client and server wireguard interfaces")
            os.system("ip netns exec client ip link delete tun_client")
            os.system("ip netns exec server ip link delete tun_server")
        else:
            print("Killing client and server")
            self.client_handle.terminate()
            time.sleep(1)
            self.server_handle.terminate()

            print("Waiting for client to terminate")
            self.client_handle.wait()
            print("Waiting for server to terminate")
            self.server_handle.wait()
            print("Exited")

        print("Waiting so that all packets can arrive")
        time.sleep(1)
        print("Writing device stats for segment 1 left")
        os.system(f"ip netns exec client ip -s -s -j link show dev vl1 > {self.outpath}/vl1_stats.js")

        print("Writing device stats for segment 1 right")
        os.system(f"ip netns exec server ip -s -s -j link show dev vr1 > {self.outpath}/vr1_stats.js")

        self.running = False

            
    def run(self, runtime=float("inf")):

        print("Starting tcpdump on client vl1 interface")
        self.tcpdump_vl1_handle = subprocess.Popen(
            f"ip netns exec client tcpdump -w {self.outpath}/vl1.pcap -s 128 -i vl1 > {self.outpath}/tcpdump_vl1_out 2> {self.outpath}/tcpdump_vl1_err",
            shell=True)

        print("Starting tcpdump on server vr1 interface")
        self.tcpdump_vr1_handle = subprocess.Popen(
            f"ip netns exec server tcpdump -w {self.outpath}/vr1.pcap -s 128 -i vr1 > {self.outpath}/tcpdump_vr1_out 2> {self.outpath}/tcpdump_vr1_err",
            shell=True)

        if self.dut == DuT.wireguard:
            print(f"Setting up wireguard server")
            print("Generating wg keys")
            os.system(f"wg genkey | tee {self.outpath}/privatekey_server | wg pubkey > {self.outpath}/publickey_server")
            os.system(f"wg genkey | tee {self.outpath}/privatekey_client | wg pubkey > {self.outpath}/publickey_client")
            
            print(f"Generating server wg setup")
            os.system("ip netns exec server ip link add dev tun_server type wireguard")
            os.system("ip netns exec server ip address add dev tun_server 192.168.200.1/24")
            os.system(f"ip netns exec server wg set tun_server listen-port 51820 private-key {self.outpath}/privatekey_server peer `cat {self.outpath}/publickey_client` allowed-ips 192.168.200.0/24 endpoint 192.168.101.2:51820")
            os.system("ip netns exec server ip link set up dev tun_server")

            print(f"Setting up client")
            os.system("ip netns exec client ip link add dev tun_client type wireguard")
            os.system("ip netns exec client ip address add dev tun_client 192.168.200.2/24")
            os.system(f"ip netns exec client wg set tun_client listen-port 51820 private-key {self.outpath}/privatekey_client peer `cat {self.outpath}/publickey_server` allowed-ips 192.168.200.0/24 endpoint 192.168.101.1:51820")
            os.system("ip netns exec client ip link set up dev tun_client")

        else:
            print(f"Starting server {self.server_command}")
            self.server_handle = subprocess.Popen(
                self.server_command,
                shell=True)

            print("Waiting for server to start")
            time.sleep(3)
        
            print(f"Starting client {self.client_command}")
            self.client_handle = subprocess.Popen(
                self.client_command,
                shell=True)

            print("Waiting for client to start")
            time.sleep(3)
        
        print("Starting tcpdump for server tun interface")
        self.tcpdump_server_handle = subprocess.Popen(
            f"ip netns exec server tcpdump -w {self.outpath}/server-tun.pcap -s 128 -i tun_server > {self.outpath}/tcpdump_server_out 2> {self.outpath}/tcpdump_server_err",
            shell=True)

        print("Starting tcpdump for client tun interface")
        self.tcpdump_client_handle = subprocess.Popen(
            f"ip netns exec client tcpdump -w {self.outpath}/client-tun.pcap -s 128 -i tun_client > {self.outpath}/tcpdump_client_out 2> {self.outpath}/tcpdump_client_err",
            shell=True)

        time.sleep(1)
        
        # start iperf3 server
        print("Starting iperf3 server")
        self.iperf3_server_handle = subprocess.Popen(
            f"ip netns exec server iperf3 -s > {self.outpath}/iperf3_server_out 2> {self.outpath}/iperf3_server_err",
            shell=True)
        # start iperf3 client
        print("Starting iperf3 client")
        self.iperf3_client_handle = subprocess.Popen(
            f"ip netns exec client iperf3 -c 192.168.200.1 -u -b 12M > {self.outpath}/iperf3_client_out 2> {self.outpath}/iperf3_client_err",
            shell=True)
        
        # check commands
        atexit.register(self.shutdown)
        signal.signal(signal.SIGTERM, self.shutdown)
        signal.signal(signal.SIGINT, self.shutdown)
        start_time = time.time()
        while True:
            time.sleep(2)
            print("All programs still running...")
            if self.dut is not DuT.wireguard:
                if self.server_handle.poll() is not None:
                    print("Server terminated")
                    break
                if self.client_handle.poll() is not None:
                    print("Client terminated")
                    break
            if time.time() - start_time > runtime:
                self.shutdown()
                break
            if not self.running:
                break
                
        
    def postprocess(self):
        print("Analyzing pcaps and extracting delay information")
        subprocess.Popen(f"cargo run --bin pcap-delay -- {self.outpath}/client-tun.pcap {self.outpath}/server-tun.pcap --l3 > {self.outpath}/frame_delay.csv 2> {self.outpath}/pcap-delay.err", shell=True).wait()

        print("Calculating CDF plot data")
        cdf_data, dropped = get_frame_csv_data(self.outpath / "frame_delay.csv")
        print("Writing CDF to file")
        write_cdf_csv(cdf_data, self.outpath / "delay_cdf.csv")
        print("Calculating HDR plot data")
        hdr_data = hdr(cdf_data)
        print("Writing HDR to file")
        write_hdr_csv(hdr_data, self.outpath / "delay_hdr.csv")
        
        print("Writing loss info to file")
        inner_loss_info = parse_inner_loss_info(self.outpath)
        write_loss_info(dropped, inner_loss_info, self.outpath, "loss_info.tex")
        

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Setup MASQUE experiment")
    parser.add_argument('outpath')
    parser.add_argument('action', choices=["create", "destroy", "run", "postprocess"])
    parser.add_argument('dut', choices=DuT.__members__.keys())
    parser.add_argument('-s', '--segments', choices=PathSegment.__members__.keys(), nargs="+")
    parser.add_argument('-i', '--impairments', choices=PathImpairments.__members__.keys(), nargs="+")

    args = parser.parse_args()
    
    assert len(args.segments) == len(args.impairments), "Count of specified path segments and impairments do not match"

    print("Creating experiment")

    e = Experiment(pathlib.Path(args.outpath),
                   DuT[args.dut],
                   False,
                   list(zip(
                       [PathSegment[seg] for seg in args.segments],
                       [PathImpairments[imp] for imp in args.impairments])))

    match args.action:
        case "create":
            e.create_network()
        case "destroy":
            e.destroy_network()
        case "run":
            print("Running experiment")
            e.run()
        case "postprocess":
            print("Running postprocessing")
            e.postprocess()
