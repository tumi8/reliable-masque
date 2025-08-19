#!/usr/bin/env python3
import argparse
from pyroute2 import IPRoute, netns
import subprocess
import contextlib

def run_in_ns(ns_name, cmd_name, cmd):
    context_stack = contextlib.ExitStack()
    
    outfile = open(cmd_name+"_out", 'w')
    context_stack.enter_context(outfile)
    
    errfile = open(cmd_name+"_err", 'w')
    context_stack.enter_context(errfile)
    
    process = subprocess.Popen(['ip', 'netns', 'exec', ns_name] + cmd, stdout=outfile, stderr=errfile)
    context_stack.enter_context(process)
    return context_stack, process

def destroy():
    try:
        netns.remove("server")
        netns.remove("client")
    except Exception as e:
        pass

def create():
    ip = IPRoute()
    try:
        print("Creating namespaces...")
        netns.create("server")
        netns.create("client")
        
        print("Creating veth pairs")
        ip.link("add", ifname="vs0", kind="veth", peer="vc0")
        
        print("Moving interfaces to namespaces")
        vs0_id = ip.link_lookup(ifname="vs0")
        vc0_id = ip.link_lookup(ifname="vc0")
        ip.link("set", index=vs0_id, net_ns_fd="server")
        ip.link("set", index=vc0_id, net_ns_fd="client")
        
        print("Done")
    except Exception as e:
        print("Something went wrong, cleaning up")
        destroy()

    ip.close()

def run():

    # start masque server
    echo "Starting masque server"
    server_context, server_handle = run_in_ns("server", "masque_server", ["cargo", "run", "--bin", "masque-server", "--", "--cert", "quiche/examples/cert.crt", "--key", "quiche/examples/cert.key"])
    # start masque client
    server_context, client_handle = run_in_ns("client", "masque_client", ["cargo", "run", "--bin", "masque-client", "--", "--cert", "quiche/examples/cert.crt", "--key", "quiche/examples/cert.key", "connect-ethernet"])

    # set IP address for client tap device
    # set IP address for server tap device

    # start tcpdump on client tap
    # start tcpdump on server tap
    
    # start iperf3 server
    # start iperf3 client
        
    with open("test", "w") as out, open("test_err", "w") as err:
        s_handle= subprocess.Popen(['ip', 'netns', 'exec', 'server', 'ip', 'link', 'list'], stdout=out, stderr=err)
        s_handle.communicate()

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
            run()
        case "postprocess":
            postprocess()
