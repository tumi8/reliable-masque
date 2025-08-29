#!/usr/bin/env python3
import argparse
from pyroute2 import IPRoute, netns, NetNS
import subprocess
import contextlib
import atexit
import time
import signal

# class NSCommand:
#     def __init__(self, ns_name, cmd_name, cmd):
#         self.ns_name = ns_name
#         self.name = cmd_name
        
#         self.context_stack = contextlib.ExitStack()
        
#         outfile = open(cmd_name+"_out", 'w')
#         self.context_stack.enter_context(outfile)
        
#         errfile = open(cmd_name+"_err", 'w')
#         self.context_stack.enter_context(errfile)
        
#         self.process = subprocess.Popen(['ip', 'netns', 'exec', ns_name] + cmd, shell=True, stdout=outfile, stderr=errfile)
#         self.context_stack.enter_context(self.process)

#     def is_alive(self):
#         self.process.poll() is None

#     def terminate(self):
#         self.process.terminate()
#         try:
#             self.process.wait(timeout=5)
#         except subprocess.TimeoutExpired as e:
#             self.kill()
#         finally:
#             self.context_stack.close()

#     def kill(self):
#         self.process.kill()
#         self.process.wait()

# class CommandWatcher:
#     def __init__(self):
#         self.commands = {}

#     def add(self, cmd):
#         self.commands[cmd.name] = cmd

#     def alive(self):
#         for n, c in self.commands.items():
#             if not c.is_alive():
#                 print(f"{n} has died")
#                 return False
#         return True

def destroy():
    try:
        netns.remove("server")
        netns.remove("client")
    except Exception as e:
        pass
    finally:
        print("Network setup has been cleaned succesfully")

def create():
    ip = IPRoute()
    try:
        print("Creating namespaces...")
        netns.create("server")
        netns.create("client")
        
        print("Creating veth pairs")
        ip.link("add", ifname="vs0", kind="veth", peer="vc0")

        print("Moving interfaces to namespaces")
        vs0_id = ip.link_lookup(ifname="vs0")[0]
        vc0_id = ip.link_lookup(ifname="vc0")[0]
        ip.link("set", index=vs0_id, net_ns_fd="server")
        ip.link("set", index=vc0_id, net_ns_fd="client")

        
        with NetNS("server") as ns:

            print("Bring server interface up")
            ns.link("set", ifname="vs0", state="up")

            print("Set IP addresses to server interface")
            ns.addr("add", index=vs0_id, address="192.168.100.1", prefixlen=24)
            
        with NetNS("client") as ns:
            print("Bring client interface up")
            ns.link("set", ifname="vc0", state="up")

            print("Set IP addresses to client interface")
            ns.addr("add", index=vc0_id, address="192.168.100.2", prefixlen=24)

        ip.close()
        print("Done")
    except Exception as e:
        print("Something went wrong, cleaning up")
        print(e)
        destroy()

    ip.close()


class Experiment:
    def __init__(self):
        pass
    
    def shutdown(self, *args):
        print("Killing iperf3 client and server")
        self.iperf3_client_handle.terminate()
        self.iperf3_client_handle.wait()
        self.iperf3_server_handle.terminate()
        self.iperf3_server_handle.wait()

        print("Killing tcpdump at client and server tap interfaces")
        self.tcpdump_client_handle.terminate()
        self.tcpdump_server_handle.terminate()
        self.tcpdump_client_handle.wait()
        self.tcpdump_server_handle.wait()
        
        print("Killing client and server")
        self.client_handle.terminate()
        self.server_handle.terminate()
        
        print("Waiting for client to terminate")
        self.client_handle.wait()
        print("Waiting for server to terminate")
        self.server_handle.wait()
        print("Exited")

    def run(self):
        # start masque server
        print("Starting masque server")
        self.server_handle = subprocess.Popen(
            "RUST_LOG=trace ip netns exec server cargo run --bin masque-server -- --cert quiche/examples/cert.crt --key quiche/examples/cert.key --listen 192.168.100.1:10443 > masque_server_out 2> masque_server_err",
            shell=True)


        print("Waiting for server to start")
        time.sleep(3)
        
        # start masque client
        print("Starting masque client")
        self.client_handle = subprocess.Popen(
            "RUST_LOG=trace ip netns exec client cargo run --bin masque-client -- -p https://192.168.100.1:10443 connect-ethernet  > masque_client_out 2> masque_client_err",
            shell=True)

        print("Waiting for masque client to start")
        time.sleep(1)

        # set IP address for server tap device
        print("Setting IP on server tap device")
        with NetNS("server") as ns:
            tap_server_id = ip.link_lookup(ifname="tap0")[0]
            ns.addr("add", index=tap_server_id, address="192.168.101.1", prefixlen=24)

        # set IP address for client tap device
        print("Setting IP on client tap device")
        with NetNS("client") as ns:
            tap_client_id = ip.link_lookup(ifname="tap_client")[0]
            ns.addr("add", index=tap_client_id, address="192.168.101.2", prefixlen=24)
        
        # start tcpdump on server tap
        print("Starting tcpdump for server tap interface")
        self.tcpdump_server_handle = subprocess.Popen(
            "ip netns exec server tcpdump -w server-tap.pcap -s 128 -i tap0 > tcpdump_server_out 2> tcpdump_server_err",
            shell=True)
        # start tcpdump on client tap
        print("Starting tcpdump for client tap interface")
        self.tcpdump_client_handle = subprocess.Popen(
            "ip netns exec client tcpdump -w client-tap.pcap -s 128 -i tap_client > tcdump_client_out 2> tcpdump_client_err",
            shell=True)

        time.sleep(1)
        
        # start iperf3 server
        print("Starting iperf3 server")
        self.iperf3_server_handle = subprocess.Popen(
            "ip netns exec server iperf3 -s -u --bind 192.168.101.1 > iperf3_server_out 2> iperf3_server_err",
            shell=True)
        # start iperf3 client
        print("Starting iperf3 client")
        self.iperf3_client_handle = subprocess.Popen(
            "ip netns exec client iperf3 -c 192.168.101.1 -u -b 100K > iperf3_client_out 2> iperf3_client_err",
            shell=True)
        
        # check commands
        #atexit.register(self.shutdown)
        signal.signal(signal.SIGTERM, self.shutdown)
        signal.signal(signal.SIGINT, self.shutdown)
        while True:
            time.sleep(2)
            print("All programs still running...")
            if self.server_handle.poll() is not None:
                print("Server terminated")
                break
            if self.client_handle.poll() is not None:
                print("Client terminated")
                break
        self.shutdown()
        
def postprocess():
    raise Exception

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Setup MASQUE experiment")
    parser.add_argument('action', choices=["create", "destroy", "run", "postprocess"])
    args = parser.parse_args()

    match args.action:
        case "create":
            create()
        case "destroy":
            destroy()
        case "run":
            e = Experiment()
            e.run()
        case "postprocess":
            postprocess()
