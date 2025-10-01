#!/usr/bin/env python3

import argparse
from enum import Enum
from experiment import Experiment, DuT, PathSegment, PathImpairments
import pathlib


if __name__ == "__main__":
    parser = argparse.ArgumentParser("Run scenario")
    parser.add_argument("scenario", choices=["none", "retransmissions", "fec", "multipath", "diversity"])

    args = parser.parse_args()

    outpath = pathlib.Path("./results")
    
    match args.scenario:
        case "none":
            duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments ]
        case "retransmissions":
            duts = [DuT.openvpn_tcp, DuT.streams]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments ]
        case "fec":
            duts = [DuT.fec]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments ]
        case "multipath":
            duts = [DuT.multipath]
            path_segments = [PathSegment.first_direct, PathSegment.second_direct]
            impairments = [ [PathImpairment.normal, pi] for pi in PathImpairments[:1] ]
        case "diversity":
            duts = [DuT.masque_paths]
            path_segments = list(PathSegment) #all
            impairments = [ [PathImpairment.high_delay, # direct 1
                             PathImpairment.high_delay, # direct 2
                             PathImpairment.normal, # masque 1
                             PathImpairment.high_delay, # masque 2
                             PathImpairment.normal, # masque_server
                             ]]
        case _:
            raise ValueError("unsupported argument")
        
    for dut in duts:
        for path_impairments in impairments:
            outpath = outpath / "none" / impairment.name
            Experiment(outpath,
                       dut,
                       path_segments,
                       path_impairments)
