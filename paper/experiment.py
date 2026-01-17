#!/usr/bin/env python3
import argparse

from pyroute2 import IPRoute, netns, NetNS

import subprocess
import contextlib
import atexit
import time
import signal
from enum import IntEnum, auto, Enum
import pathlib
import os
import json
import psutil
import numpy as np
import re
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

    @property
    def ns_left(self):
        match self:
            case PathSegment.first_direct | PathSegment.second_direct | PathSegment.first_masque | PathSegment.second_masque:
                return "client"
            case PathSegment.masque_server:
                return "masque"

    @property
    def ns_right(self):
        match self:
            case PathSegment.first_direct | PathSegment.second_direct | PathSegment.masque_server:
                return "server"
            case PathSegment.first_masque | PathSegment.second_masque:
                return "masque"

class PathImpairments(IntEnum):
    normal = auto()
    bottleneck = auto()
    random_loss = auto()
    burst_loss = auto()
    high_delay = auto()
    masque = auto ()
    none = auto()

    @property
    def testcase(self):
        return self is not PathImpairments.masque
    @property
    def netem_config(self):
        match self:
            case PathImpairments.normal:
                return "delay 20ms limit 10000"
            case PathImpairments.bottleneck:
                return "delay 20ms rate 500kbit limit 10000"
            case PathImpairments.random_loss:
                return "delay 20ms loss random 0.5% limit 10000"
            case PathImpairments.burst_loss:
                return "delay 20ms loss gemodel 0.1% 50% 95% 0.1% limit 10000"
            case PathImpairments.high_delay:
                return "delay 30ms limit 15000"
            case PathImpairments.masque:
                return "delay 5ms limit 5000"
            case PathImpairments.none:
                return ""

def terminate(proc_pid):
    try:
        process = psutil.Process(proc_pid)
    except psutil.NoSuchProcess:
        print(f"Process {proc_pid} not found")
        return
    for proc in process.children(recursive=True):
        try:
            proc.terminate()
            proc.wait(5)
        except psutil.TimeoutExpired:
            print(f"{proc.pid} failed to terminate, killing")
            proc.kill()
            proc.wait()
    try:
        process.terminate()
        process.wait()
    except psutil.TimeoutExpired:
        print(f"{proc.pid} failed to terminate, killing")
        proc.kill()
        proc.wait()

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

            
class Experiment:
    def __init__(self, outpath, dut, logging, release, *pathconfigs, rate=1000, parallel=1, udp=True):
        self.running = True
        print(f"Running experiment with dut {dut.name} and pathconfigs {pathconfigs}")

        self.dut = dut
        self.outpath = outpath
        self.parallel = parallel
        self.outpath.mkdir(parents=True, exist_ok=True)
        if udp:
            self.udp_flag = "-u"
        else:
            self.udp_flag = ""

        self.pathconfigs = pathconfigs[0]
        self.rate=rate

        if logging:
            masque_prefix = "RUST_LOG=trace "
        else:
            masque_prefix = ""

        if release:
            release_flag = "-r "
        else:
            release_flag = ""

        self.masque_command = None
        match self.dut:
            case DuT.wireguard:
                pass
                
            case DuT.openvpn_udp:
                # set MTU?
                self.server_command = f"{masque_prefix}ip netns exec server openvpn --dev tun_server --remote 192.168.101.2 1194 udp --topology subnet --ifconfig 192.168.200.1 255.255.255.0 > {self.outpath}/openvpn_server_out 2> {self.outpath}/openvpn_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client openvpn --dev tun_client  --remote 192.168.101.1 1194 udp --topology subnet --ifconfig 192.168.200.2 255.255.255.0 > {self.outpath}/openvpn_client_out 2> {self.outpath}/openvpn_client_err"
                
            case DuT.openvpn_tcp:
                # set MTU?
                self.server_command = f"ip netns exec server openvpn --proto tcp-server --dev tun_server --remote 192.168.101.2 1194 tcp-server --topology subnet --ifconfig 192.168.200.1 255.255.255.0 > {self.outpath}/openvpn_server_out 2> {self.outpath}/openvpn_server_err"
                self.client_command = f"ip netns exec client openvpn --proto tcp-client --dev tun_client --remote 192.168.101.1 1194 tcp-client --topology subnet --ifconfig 192.168.200.2 255.255.255.0 > {self.outpath}/openvpn_client_out 2> {self.outpath}/openvpn_client_err"
                
            case DuT.datagrams:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run {release_flag} --bin masque-server -- --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.101.1:10443 --ip-addr 192.168.200.1 > {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client cargo run {release_flag} --bin masque-client -- -a 192.168.101.2:0 -s https://192.168.101.1:10443 connect-ip 192.168.200.2 --detach > {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"
                
            case DuT.streams:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run {release_flag} --bin masque-server -- --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.101.1:10443 --ip-addr 192.168.200.1 --capsules > {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client cargo run {release_flag} --bin masque-client -- -a 192.168.101.2:0 -s https://192.168.101.1:10443 --capsules connect-ip 192.168.200.2 --detach > {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"

            case DuT.fec:
                self.server_command = f"{masque_prefix}ip netns exec server "\
                    f"cargo run {release_flag} --bin masque-server -- "\
                    f"--cert quiche/examples/cert.crt --key quiche/examples/cert.key "\
                    f"--listen 192.168.101.1:10443 "\
                    f"--ip-addr 192.168.200.1 "\
                    f"--capsules --fec "\
                    f"> {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client "\
                    f"cargo run {release_flag} --bin masque-client -- "\
                    f"-a 192.168.101.2:0 "\
                    f"-s https://192.168.101.1:10443 "\
                    f"--capsules --fec "\
                    f"connect-ip 192.168.200.2 --detach "\
                    f"> {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"

            case DuT.multipath:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run {release_flag} --bin masque-server -- --initial-max-paths 2 --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.101.1:10443 --listen 192.168.102.1:10443 --ip-addr 192.168.200.1 > {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"
                self.client_command = f"{masque_prefix}ip netns exec client cargo run {release_flag} --bin masque-client -- --initial-max-paths 2 -a 192.168.101.2:0 -a 192.168.102.2:0 -s https://192.168.101.1:10443 -s https://192.168.102.1:10443 connect-ip 192.168.200.2 --detach > {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"
            
            case DuT.masque_paths:
                self.server_command = f"{masque_prefix}ip netns exec server cargo run {release_flag} --bin masque-server -- "\
                    "--initial-max-paths 3 "\
                    "--active-connection-id-limit 3 "\
                    "--cert quiche/examples/cert.crt --key quiche/examples/cert.key "\
                    "--listen 192.168.101.1:10443 "\
                    "--listen 192.168.102.1:10443 "\
                    "--listen 192.168.105.1:10443 "\
                    "--layered "\
                    f"--ip-addr 192.168.200.1 "\
                    f"> {self.outpath}/masque_server_out 2> {self.outpath}/masque_server_err"

                self.masque_command = f"{masque_prefix}ip netns exec masque cargo run {release_flag} --bin masque-server -- "\
                    "--initial-max-paths 2 --cert quiche/examples/cert.crt --key quiche/examples/cert.key "\
                    "--listen 192.168.103.1:10443 --listen 192.168.104.1:10443 "\
                    f"> {self.outpath}/udp_server_out 2> {self.outpath}/udp_server_err"

                self.client_command = f"{masque_prefix}ip netns exec client cargo run {release_flag} --bin masque-client -- "\
                    "--initial-max-paths 3 "\
                    "--active-connection-id-limit 3 "\
                    "-a 192.168.101.2:0 -a 192.168.102.2:0 "\
                    "-s https://192.168.101.1:10443 -s https://192.168.102.1:10443 "\
                    "--proxies-src 192.168.103.2:0 --proxies-src 192.168.104.2:0 "\
                    "--proxies-dst 192.168.103.1:10443 --proxies-dst 192.168.104.1:10443 "\
                    "--udp-proxy-to 192.168.105.1:10443 " \
                    "connect-ip 192.168.200.2 --detach "\
                    f"> {self.outpath}/masque_client_out 2> {self.outpath}/masque_client_err"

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

            print(self.pathconfigs)
            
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

            print("Ensure bbr Kernel module is loaded")
            os.system("modprobe tcp_bbr")
            print("Setting congestion control to bbr")
            os.system("sysctl net.ipv4.tcp_congestion_control=cubic")
            
            print("Done")
        except Exception as e:
            print("Something went wrong, cleaning up")
            print(e)
            self.destroy_network()

        ip.close()
    
    def shutdown(self, *args):
        atexit.unregister(self.shutdown)

        print("Killing iperf3 client and server")
        
        terminate(self.iperf3_client_handle.pid)
        terminate(self.iperf3_server_handle.pid)

        time.sleep(10)

        print("Killing tcpdump at client and server tun interfaces")
        terminate(self.tcpdump_client_handle.pid)
        terminate(self.tcpdump_server_handle.pid)

        time.sleep(1)
        
        if self.dut == DuT.wireguard:
            print("Deleting client and server wireguard interfaces")
            os.system("ip netns exec client ip link delete tun_client")
            time.sleep(1)
            os.system("ip netns exec server ip link delete tun_server")
        else:
            print("Killing client and server")
            terminate(self.client_handle.pid)
            time.sleep(1)
            
            if self.masque_command:
                print("Killing masque server")
                terminate(self.masque_handle.pid)

            terminate(self.server_handle.pid)
            print("Exited")

        print("Waiting so that all packets can arrive")
        self.running = False
            
    def run_delay(self, runtime=float("inf")):
        print(f"Flush iptable rules for interfaces")
        os.system(f"ip netns exec client iptables --flush")
        os.system(f"ip netns exec server iptables --flush")
        os.system(f"ip netns exec masque iptables --flush")
            
        for segment, impairment in self.pathconfigs:
            
            print(f"Add iptable rules for vl{segment} and vr{segment} interfaces")
            os.system(f"ip netns exec {segment.ns_left} iptables -A INPUT -i vl{segment}")
            os.system(f"ip netns exec {segment.ns_left} iptables -A OUTPUT -o vl{segment}")
            os.system(f"ip netns exec {segment.ns_right} iptables -A INPUT -i vr{segment}")
            os.system(f"ip netns exec {segment.ns_right} iptables -A OUTPUT -o vr{segment}")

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
            if self.masque_command:
                print(f"Starting masque relay {self.masque_command}")
                self.masque_handle = subprocess.Popen(
                    self.masque_command,
                    shell=True)
                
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
            f"ip netns exec server iperf3 -s -J -1 > {self.outpath}/iperf3_server_out 2> {self.outpath}/iperf3_server_err",
            shell=True)

        # start iperf3 client
        print("Starting iperf3 client")
        self.iperf3_client_handle = subprocess.Popen(
            f"ip netns exec client iperf3 -c 192.168.200.1 {self.udp_flag} -b {self.rate}K -t 0 -J --parallel {self.parallel} > {self.outpath}/iperf3_client_out 2> {self.outpath}/iperf3_client_err",
            shell=True)

        
        # check commands
        # atexit.register(self.shutdown)
        # signal.signal(signal.SIGTERM, self.shutdown)
        # signal.signal(signal.SIGINT, self.shutdown)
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
                if self.masque_command and self.masque_handle.poll() is not None:
                    print("Masque terminated")
                    break

            if time.time() - start_time > runtime:
                self.shutdown()
                return
            if not self.running:
                return

    @property
    def get_tex_prefix(self):
        "".join([ p.replace("_", "").capitalize() for p in self.outpath.parts ])
        
    def get_e2e_loss_tex_macro(self):
        return f"\\Outer{self.get_tex_prefix}Percentage"

    def get_inner_loss_tex_macro(self):
        return f"\\Inner{self.get_tex_prefix}LrLoss"
    
    def postprocess_delay(self):
        print("Analyzing pcaps and extracting delay information")
        subprocess.Popen(f"RUST_LOG=info cargo run --bin pcap-delay -- {self.outpath}/client-tun.pcap {self.outpath}/server-tun.pcap --l3 > {self.outpath}/frame_delay.csv 2> {self.outpath}/pcap-delay.err", shell=True).wait()

        print("Ignoring last 25 packets for cdf calculation")
        os.system(f"head -n -25 {self.outpath / 'frame_delay.csv'} > {self.outpath / 'tmp.csv'} && mv {self.outpath / 'tmp.csv'} {self.outpath / 'frame_delay.csv'}")
        
        print("Calculating CDF plot data")
        cdf_data, dropped = get_frame_csv_data(self.outpath / "frame_delay.csv")


        print("Writing CDF to file")
        write_cdf_csv(cdf_data, self.outpath / "delay_cdf.csv")
        print("Calculating HDR plot data")
        hdr_data = hdr(cdf_data)
        print("Writing HDR to file")
        write_hdr_csv(hdr_data, self.outpath / "delay_hdr.csv")

    def postprocess_loss_throughput(self):
        print("Writing loss info to file")
        self.write_loss_info(self.outpath, "loss_info.tex")
        
    def write_loss_info(self, outpath, filename):
        e2e_tx = pcap_get_packet_count(outpath / "client-tun.pcap", "192.168.200.1")
        e2e_rx = pcap_get_packet_count(outpath / "server-tun.pcap", "192.168.200.1")
        e2e_lost = e2e_tx - e2e_rx
        e2e_loss_percentage = (1 - (e2e_rx / e2e_tx)) * 100.0

        prefix = "".join([ p.replace("_", "").replace("-", "").capitalize() for p in outpath.parts ])
        prefix = re.sub(r'\d', "", prefix)

        out = f"\\newcommand\\Outer{prefix}Tx{{{e2e_tx}}}\n"
        out += f"\\newcommand\\Outer{prefix}Rx{{{e2e_rx}}}\n"
        out += f"\\newcommand\\Outer{prefix}Lost{{{e2e_lost}}}\n"
        out += f"\\newcommand\\Outer{prefix}Percentage{{{e2e_loss_percentage:.2f}}}\n\n"

        pkts = {
            'rx': {
                'l': {},
                'r': {}
            },
            'tx': {
                'l': {},
                'r': {},
            },
        }

        loss_percent = {'lr': {}, 'rl': {}}
        loss_total = {'lr': {}, 'rl': {}}
        throughput = {}
        sent_bytes = {}

        with open(outpath / "iperf3_server_out") as f:
            iperf3_server_out = json.load(f)
            measurement_duration = iperf3_server_out['end']['sum_received']['seconds']
            e2e_goodput = iperf3_server_out['end']['sum_received']['bits_per_second']
        with open(outpath / "iperf3_client_out") as f:
            iperf3_client_out = json.load(f)
            e2e_throughput = iperf3_client_out['end']['sum_sent']['bits_per_second']
        
        for segment, impairment in self.pathconfigs:
            pkts['rx']['l'][segment] = iptables_get_packet_count(segment.ns_left, "INPUT", f"vl{segment}")
            pkts['tx']['l'][segment] = iptables_get_packet_count(segment.ns_left, "OUTPUT", f"vl{segment}")
            pkts['rx']['r'][segment] = iptables_get_packet_count(segment.ns_right, "INPUT", f"vr{segment}")
            pkts['tx']['r'][segment] = iptables_get_packet_count(segment.ns_right, "OUTPUT", f"vr{segment}")

            try:
                loss_percent['lr'][segment] = 100 * (pkts['tx']['l'][segment] - pkts['rx']['r'][segment]) / pkts['tx']['l'][segment]
            except ZeroDivisionError:
                loss_percent['lr'][segment] = 0
            try: 
                loss_percent['rl'][segment] = 100 * (pkts['tx']['r'][segment] - pkts['rx']['l'][segment]) / pkts['tx']['r'][segment]
            except ZeroDivisionError:
                loss_percent['rl'][segment] = 0

            loss_total['lr'][segment] = pkts['tx']['l'][segment] - pkts['rx']['r'][segment]
            loss_total['rl'][segment] = pkts['tx']['r'][segment] - pkts['rx']['l'][segment]
            segment_name = segment.name.replace("_", "")
            
            out += f"\\newcommand\\Vl{segment_name}{prefix}Rx{{{pkts['rx']['l'][segment]}}}\n"
            out += f"\\newcommand\\Vr{segment_name}{prefix}Rx{{{pkts['rx']['r'][segment]}}}\n"
            out += f"\\newcommand\\Vl{segment_name}{prefix}Tx{{{pkts['tx']['l'][segment]}}}\n"
            out += f"\\newcommand\\Vr{segment_name}{prefix}Tx{{{pkts['tx']['r'][segment]}}}\n"
            out += f"\\newcommand\\Inner{prefix}Lr{segment_name}Loss{{{loss_percent['lr'][segment]:.2f}}}\n"
            out += f"\\newcommand\\Inner{prefix}Rl{segment_name}Loss{{{loss_percent['rl'][segment]:.2f}}}\n\n"
            out += f"\\newcommand\\Inner{prefix}Lr{segment_name}Total{{{loss_total['lr'][segment]}}}\n"
            out += f"\\newcommand\\Inner{prefix}Rl{segment_name}Total{{{loss_total['rl'][segment]}}}\n\n"

            sent_bytes[segment] = iptables_get_bytes(segment.ns_left, "OUTPUT", f"vl{segment}")
            throughput[segment] = 8 * sent_bytes[segment] / measurement_duration

            out += f"\\newcommand\\SentBytes{prefix}{segment_name}{{{sent_bytes[segment]}}}\n"
            out += f"\\newcommand\\Throughput{prefix}{segment_name}{{{(throughput[segment] / 10**6):.2f}}}\n"

        out +=  f"\\newcommand\\Goodput{prefix}{{{(e2e_goodput / 10**6):.2f}}}\n"
        out +=  f"\\newcommand\\Duration{prefix}{{{measurement_duration:.2f}}}\n"

        with open(outpath / filename, 'w') as f:
            f.write(out)

        with open(outpath / "e2e_goodput", 'w') as f:
            f.write(f"{e2e_goodput}")
            
        with open(outpath / "e2e_throughput", 'w') as f:
            f.write(f"{e2e_throughput}")

    def delete_pcaps(self, outpath):
        (outpath / "client-tun.pcap").unlink()
        (outpath / "server-tun.pcap").unlink()

def iptables_get_packet_count(namespace, chain, interface):
    print(f"Getting packet counts for {chain} chain, on {interface} interface in {namespace} ns")
    return int(
        next(
            filter(
                lambda line: interface in line,
                subprocess.check_output(
                    ["ip", "netns", "exec", namespace, "iptables" ,"-L", chain, "-v", "--exact"])
                .decode('ascii')
                .splitlines()
            )
        ).strip().split()[0]
    )

def iptables_get_bytes(namespace, chain, interface):
    print(f"Getting packet bytes for {chain} chain, on {interface} interface in {namespace} ns")
    return int(
        next(
            filter(
                lambda line: interface in line,
                subprocess.check_output(
                    ["ip", "netns", "exec", namespace, "iptables" ,"-L", chain, "-v", "--exact"])
                .decode('ascii')
                .splitlines()
            )
        ).strip().split()[1]
    )

def pcap_get_packet_count(file, dst):
    return int(subprocess
               .check_output(f'tshark -r {file} -Y "ip.dst == {dst}" | wc -l',
                             shell=True)
               .decode('ascii'))

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Setup MASQUE experiment")
    parser.add_argument('outpath')
    parser.add_argument('action', choices=["create", "destroy", "run", "postprocess"])
    parser.add_argument('dut', choices=DuT.__members__.keys())
    parser.add_argument('-s', '--segments', choices=PathSegment.__members__.keys(), nargs="+")
    parser.add_argument('-i', '--impairments', choices=PathImpairments.__members__.keys(), nargs="+")
    parser.add_argument('--logging', action='store_true')
    parser.add_argument('-r', '--release', action='store_true')

    args = parser.parse_args()
    
    assert len(args.segments) == len(args.impairments), "Count of specified path segments and impairments do not match"
    
    pathconfigs = list(zip(
        [PathSegment[seg] for seg in args.segments],
        [PathImpairments[imp] for imp in args.impairments]))
        
    print(f"Creating experiment with pathconfigs {pathconfigs}")

    
    
    e = Experiment(pathlib.Path(args.outpath),
                   DuT[args.dut],
                   args.logging,
                   args.release,
                   pathconfigs)
    
    match args.action:
        case "create":
            e.create_network()
        case "destroy":
            e.destroy_network()
        case "run":
            print("Running experiment")
            e.run_delay()
        case "postprocess":
            print("Running postprocessing")
            e.postprocess_delay()
            e.postprocess_loss_throughput()
