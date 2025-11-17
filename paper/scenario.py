#!/usr/bin/env python3

import argparse
from enum import Enum
from experiment import Experiment, DuT, PathSegment, PathImpairments
import pathlib


if __name__ == "__main__":
    parser = argparse.ArgumentParser("Run scenario")
    parser.add_argument("scenario", choices=["none", "retransmissions", "fec", "multipath", "diversity"])
    parser.add_argument("--duts", choices=DuT.__members__.keys(), nargs="*")
    parser.add_argument("--impairments", choices=PathImpairments.__members__.keys(), nargs="*")
    
    args = parser.parse_args()
    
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
            impairments = [ [PathImpairments.normal, pi] for pi in PathImpairments[:1] ]
        case "diversity":
            duts = [DuT.masque_paths]
            path_segments = list(PathSegment) #all
            impairments = [ [PathImpairments.high_delay, # direct 1
                             PathImpairments.high_delay, # direct 2
                             PathImpairments.normal, # masque 1
                             PathImpairments.high_delay, # masque 2
                             PathImpairments.normal, # masque_server
                             ]]
        case _:
            raise ValueError("unsupported argument")

    if args.duts:
        duts = [DuT[dut] for dut in args.duts if DuT[dut] in duts]
    print(f"Running with DuTs {duts}")

    if args.impairments:
        impairments = [[PathImpairments[impairment]] for impairment in args.impairments if [PathImpairments[impairment]] in impairments]
    print(f"Running with impairments {impairments}")
        
    for dut in duts:
        for path_impairments in impairments:
            outpath = pathlib.Path("./results") / \
                args.scenario / \
                DuT(dut).name / \
                '-'.join([ impairment.name for impairment in path_impairments ])
            
            print(f"Initializing experiment {outpath}")
            pathconfigs = list(zip(
                path_segments,
                path_impairments))

            e = Experiment(outpath,
                           dut,
                           False,
                           pathconfigs)
            
            print(f"Creating experiment network for {outpath}")
            e.create_network()

            print(f"Running experiment {outpath}")
            e.run(20)
            print(f"Postprocessing experiment {outpath}")
            e.postprocess()

            print(f"Destroying experiment network {outpath}")
            e.destroy_network()

            print()
            print()

            
