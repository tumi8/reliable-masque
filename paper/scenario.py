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
    parser.add_argument("--step", choices=["create", "run", "postprocess", "destroy"])
    parser.add_argument("--logging", action="store_true")
    parser.add_argument('-r', '--release', action='store_true')
    
    args = parser.parse_args()
    logging = args.logging
        
    match args.scenario:
        case "none":
            duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments if pi.testcase]
        case "retransmissions":
            duts = [DuT.openvpn_tcp, DuT.streams]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments if pi.testcase ]
        case "fec":
            duts = [DuT.fec]
            path_segments = [PathSegment.first_direct]
            impairments = [ [pi] for pi in PathImpairments if pi.testcase]
        case "multipath":
            duts = [DuT.multipath]
            path_segments = [PathSegment.first_direct, PathSegment.second_direct]
            impairments = [ [PathImpairments.normal, pi] for pi in PathImpairments if pi.testcase ]
        case "diversity":
            duts = [DuT.masque_paths]
            path_segments = list(PathSegment) #all
            impairments = [ [PathImpairments.high_delay, # p1
                             PathImpairments.normal, # p2
                             PathImpairments.masque, # p3
                             PathImpairments.normal, # p4
                             PathImpairments.masque, # p5
                             ]]
        case _:
            raise ValueError("unsupported argument")

    if args.duts:
        duts = [DuT[dut] for dut in args.duts if DuT[dut] in duts]
    print(f"Running with DuTs {duts}")

    if args.impairments:
        impairments = [[PathImpairments[impairment]] for impairment in args.impairments if [PathImpairments[impairment]] in impairments]
    print(f"Running with impairments {impairments}")

    steps = ["create", "run", "postprocess", "destroy"]
    if args.step:
        steps = [args.step]
        
    print(f"Running steps {steps}")

    for dut in duts:
        for path_impairments in impairments:
            outpath = pathlib.Path("./results") / \
                args.scenario / \
                DuT(dut).name / \
                '-'.join([ impairment.name for impairment in path_impairments ])
            pathconfigs = list(zip(
                path_segments,
                path_impairments))

            e = Experiment(outpath,
                           dut,
                           logging,
                           args.release,
                           pathconfigs)

            for step in steps:
                match step:
                    case "create":
                        print(f"Initializing experiment {outpath}")
            
                        print(f"Creating experiment network for {outpath}")
                        e.create_network()
                    case "run":
                        print(f"Running experiment {outpath}")
                        e.run_delay(200)
                    case "postprocess":
                        print(f"Postprocessing experiment {outpath}")
                        e.postprocess_delay()
                    case "destroy":
                        print(f"Destroying experiment network {outpath}")
                        e.destroy_network()
        print()
        print()

            
