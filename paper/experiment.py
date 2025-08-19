#!/usr/bin/env python3
import argparse
from pyroute2 import IPRoute, netns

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
    finally:
        destroy()

    ip.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Setup MASQUE experiment")
    parser.add_argument('action', choices=["create", "destroy"])
    args = parser.parse_args()

    match args.action:
        case "create":
            create()
        case "destroy":
            destroy()
