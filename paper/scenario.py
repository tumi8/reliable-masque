#!/usr/bin/env python3

import argparse
from enum import Enum
from experiment import Experiment, DuT, PathSegment, PathImpairments
import pathlib
import csv

class Scenario():
    def filter_args(self):
        if self.args.duts:
            self.duts = [DuT[dut] for dut in args.duts if DuT[dut] in self.duts]
            print(f"Running with DuTs {self.duts}")
            
        if self.args.impairments:
            impairments = [[PathImpairments[impairment]] for impairment in self.args.impairments if [PathImpairments[impairment]] in self.impairments]
            print(f"Running with impairments {self.impairments}")
            
        if self.args.step:
            self.steps = [self.args.step]
            print(f"Running steps {steps}")

class DelayScenario(Scenario):
    def __init__(self, args):
        self.args = args
        match self.args.scenario:
            case "none":
                self.duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase]
            case "retransmissions":
                self.duts = [DuT.openvpn_tcp, DuT.streams]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase ]
            case "fec":
                self.duts = [DuT.fec]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase]
            case "multipath":
                self.duts = [DuT.multipath]
                self.path_segments = [PathSegment.first_direct, PathSegment.second_direct]
                self.impairments = [ [PathImpairments.normal, pi] for pi in PathImpairments if pi.testcase ]
            case "diversity":
                self.duts = [DuT.masque_paths]
                self.path_segments = list(PathSegment) #all
                self.impairments = [ [PathImpairments.high_delay, # p1
                                      PathImpairments.normal, # p2
                                      PathImpairments.masque, # p3
                                      PathImpairments.normal, # p4
                                      PathImpairments.masque, # p5
                                      ]]
            case _:
                raise ValueError("unsupported argument")

        self.steps = ["create", "run", "postprocess", "destroy"]
        
        self.filter_args()

    def run(self):
        for dut in self.duts:
            for path_impairments in self.impairments:
                outpath = pathlib.Path("./results") / \
                    self.args.scenario / \
                    DuT(dut).name / \
                    '-'.join([ impairment.name for impairment in path_impairments ])
                pathconfigs = list(zip(
                    self.path_segments,
                    path_impairments))

                e = Experiment(outpath,
                               dut,
                               args.logging,
                               args.release,
                               pathconfigs)

                for step in self.steps:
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
                            e.postprocess_loss_throughput()
                        case "destroy":
                            print(f"Destroying experiment network {outpath}")
                            e.destroy_network()
            print()
            print()

class ThroughputScenario(Scenario):
    def __init__(self, args):
        self.args = args
        self.duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
        self.path_segments = [PathSegment.first_direct]
        self.impairments = [ [PathImpairments.none],
                             [PathImpairments.random_loss],
                             [PathImpairments.burst_loss],
                             [PathImpairments.high_delay] ]
        self.steps = ["create", "run", "postprocess", "destroy"]
        self.filter_args()
        match (self.args.duts[0], self.args.impairments[0]):
            case ("openvpn_udp", _):
                # max ~350mbit/s
                #offered_loads = range(50 * 10**3, 1001 * 10**3, 50 * 10**3)
                self.offered_loads = range(250 * 10**3, 3001 * 10**3, 250 * 10**3)
            case ("datagrams", "none"):
                # max ~700mbit/s
                self.offered_loads = range(250 * 10**3, 1501 * 10**3, 250 * 10**3)
            case ("datagrams", "random_loss"):
                # max ~1mbit/s
                self.offered_loads = range(250, 3001, 250)
            case ("datagrams", "burst_loss"):
                # max ~1mbit/s
                self.offered_loads = range(250, 3001, 250)
            case ("wireguard", _):
                self.offered_loads = range(500 * 10**3, 5001 * 10**3, 500 * 10**3)

    def run(self):
        for dut in self.duts:
            for path_impairments in self.impairments:
                for offered_load in self.offered_loads:
                    outpath = pathlib.Path("./results_throughput") / \
                        DuT(dut).name / \
                        '-'.join([ impairment.name for impairment in path_impairments ]) / \
                        str(self.offered_load)
                    pathconfigs = list(zip(
                        self.path_segments,
                        path_impairments))

                    e = Experiment(outpath,
                               dut,
                               self.args.logging,
                               self.args.release,
                               pathconfigs,
                               rate=offered_load,
                               parallel=1)
                    for step in self.steps:
                        match step:
                            case "create":
                                print(f"Initializing experiment {outpath}")
                                print(f"Creating experiment network for {outpath}")
                                e.create_network()
                            case "run":
                                print(f"Running experiment {outpath}")
                                e.run_delay(20)
                            case "postprocess":
                                print(f"Postprocessing experiment {outpath}")
                                e.postprocess_loss_throughput()
                            case "destroy":
                                print(f"Destroying experiment network {outpath}")
                                e.destroy_network()
                print()
                print()

class ThroughputAggregateScenario(ThroughputScenario):
    def run(self):
        for dut in duts:
            for path_impairments in impairments:
                throughput_data = []
                for offered_load in offered_loads:
                    outpath = pathlib.Path("./results_throughput") / \
                        DuT(dut).name / \
                        '-'.join([ impairment.name for impairment in path_impairments ]) / \
                        str(offered_load)
                    pathconfigs = list(zip(
                        path_segments,
                        path_impairments))
                    with open(outpath / "e2e_goodput") as f:
                        goodput = float(f.read())
                    with open(outpath / "e2e_throughput") as f:
                        throughput = float(f.read())
                    throughput_data.append({'offered': throughput,
                                            'forwarded': goodput})

                    with open(pathlib.Path("./results_throughput") / \
                        DuT(dut).name / \
                        '-'.join([ impairment.name for impairment in path_impairments ]) / "throughput.csv", 'w', newline='') as f:
                        writer = csv.DictWriter(f, fieldnames = ["offered", "forwarded"])
                        writer.writeheader()
                        for row in throughput_data:
                            writer.writerow(row)

class TcpScenario(Scenario):
    def __init__(self, args):
        self.args = args
        match self.args.scenario:
            case "none":
                self.duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase]
            case "retransmissions":
                self.duts = [DuT.openvpn_tcp, DuT.streams]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase ]
            case "fec":
                self.duts = [DuT.fec]
                self.path_segments = [PathSegment.first_direct]
                self.impairments = [ [pi] for pi in PathImpairments if pi.testcase]
            case "multipath":
                self.duts = [DuT.multipath]
                self.path_segments = [PathSegment.first_direct, PathSegment.second_direct]
                self.impairments = [ [PathImpairments.normal, pi] for pi in PathImpairments if pi.testcase ]
            case "diversity":
                self.duts = [DuT.masque_paths]
                self.path_segments = list(PathSegment) #all
                self.impairments = [ [PathImpairments.high_delay, # p1
                                      PathImpairments.normal, # p2
                                      PathImpairments.masque, # p3
                                      PathImpairments.normal, # p4
                                      PathImpairments.masque, # p5
                                      ]]
            case _:
                raise ValueError("unsupported argument")

        self.steps = ["create", "run", "postprocess", "destroy"]

        self.filter_args()

        self.range_max = 3

    def run(self):
        for dut in self.duts:
            for path_impairments in self.impairments:
                for i in range(0, self.range_max):
                    outpath = pathlib.Path("./results_tcp") / \
                        self.args.scenario / \
                        DuT(dut).name / \
                        '-'.join([ impairment.name for impairment in path_impairments ]) / \
                        str(i)
                    pathconfigs = list(zip(
                        self.path_segments,
                        path_impairments))

                    e = Experiment(outpath,
                                   dut,
                                   args.logging,
                                   args.release,
                                   pathconfigs,
                                   rate=0,
                                   udp=False
                                   )
                    for step in self.steps:
                        match step:
                            case "create":
                                print(f"Initializing experiment {outpath}")
                                print(f"Creating experiment network for {outpath}")
                                e.create_network()
                            case "run":
                                print(f"Running experiment {outpath}")
                                e.run_delay(10)
                            case "postprocess":
                                print(f"Postprocessing experiment {outpath}")
                                e.postprocess_loss_throughput()
                                e.delete_pcaps(outpath)
                            case "destroy":
                                print(f"Destroying experiment network {outpath}")
                                e.destroy_network()
        print()
        print()

class TcpAggregateScenario(TcpScenario):
    def run(self):
        tex = ""
        exp_no = 0
        for dut in self.duts:
            for path_impairments in self.impairments:
                tcp_data = []
                for i in range(0, self.range_max):
                    outpath = pathlib.Path("./results_tcp") / \
                        self.args.scenario / \
                        DuT(dut).name / \
                        '-'.join([ impairment.name for impairment in path_impairments ]) / \
                        str(i)
                    pathconfigs = list(zip(
                        self.path_segments,
                        path_impairments))

                    with open(outpath / "e2e_goodput") as f:
                        goodput = float(f.read())
                    tcp_data.append({'iteration': i,
                                     'throughput': goodput})

                throughput_csv_path = pathlib.Path("./results_tcp") / \
                    self.args.scenario / \
                    DuT(dut).name / \
                    '-'.join([ impairment.name for impairment in path_impairments ]) \
                    / "throughput.csv"
                with open(throughput_csv_path, 'w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames = ["iteration", "throughput"])
                    writer.writeheader()
                    for row in tcp_data:
                        writer.writerow(row)

                tex += fr"""
\addplot[
      only marks,
    ] table [
      col sep=comma,
      x expr={exp_no} + 0.33 + \thisrow{{iteration}} / {3 * self.range_max},
      y expr=\thisrow{{throughput}} / 1000000,
    ] {{{throughput_csv_path}}};
    \node[anchor=east, rotate=90] at (axis cs:{exp_no}.5, 0) [xshift=-2cm] {{{DuT(dut).name.replace("_", " ")} {'-'.join ([ impairment.name.replace("_", " ") for impairment in path_impairments ])}}};
"""
                exp_no += 1
                
        with open(pathlib.Path("./results_tcp") / self.args.scenario / "tcp_plot.tex", "w" ) as f:
            f.write(tex)
                
if __name__ == "__main__":
    parser = argparse.ArgumentParser("Run scenario")
    command_parser = parser.add_subparsers(help="Command help", dest="command")

    command_parsers = []
    command_parsers.append(command_parser.add_parser("delay", help="Perform delay and loss measurements"))
    command_parsers.append(command_parser.add_parser("throughput", help="Run throughput measurement"))
    command_parsers.append(command_parser.add_parser("throughput_aggregate", help="Collect throughput measurement results"))
    command_parsers.append(command_parser.add_parser("tcp", help="Perform TCP throughput measurement"))
    command_parsers.append(command_parser.add_parser("tcp_aggregate", help="Perform TCP throughput measurement"))

    for cmd_parser in command_parsers:
        cmd_parser.add_argument("scenario", choices=["none", "retransmissions", "fec", "multipath", "diversity"])
        cmd_parser.add_argument("--duts", choices=DuT.__members__.keys(), nargs="*")
        cmd_parser.add_argument("--impairments", choices=PathImpairments.__members__.keys(), nargs="*")
        cmd_parser.add_argument("--step", choices=["create", "run", "postprocess", "destroy"])
        cmd_parser.add_argument("--logging", action="store_true")
        cmd_parser.add_argument('-r', '--release', action='store_true')

    args = parser.parse_args()

    match args.command:
        case "delay":
            scenario = DelayScenario(args)
        case "throughput":
            scenario = ThroughputScenario(args)
        case "throughput_aggregate":
            scenario = ThroughputAggregateScenario(args)
        case "tcp":
            scenario = TcpScenario(args)
        case "tcp_aggregate":
            scenario = TcpAggregateScenario(args)

    scenario.run()
    exit()
 
    # match (args.duts[0], args.impairments[0]):
    #     case ("openvpn_udp", _):
    #         # max ~350mbit/s
    #         #offered_loads = range(50 * 10**3, 1001 * 10**3, 50 * 10**3)
    #         offered_loads = range(250 * 10**3, 3001 * 10**3, 250 * 10**3)
    #     case ("datagrams", "none"):
    #         # max ~700mbit/s
    #         offered_loads = range(250 * 10**3, 1501 * 10**3, 250 * 10**3)
    #     case ("datagrams", "random_loss"):
    #         # max ~1mbit/s
    #         offered_loads = range(250, 3001, 250)
    #     case ("datagrams", "burst_loss"):
    #         # max ~1mbit/s
    #         offered_loads = range(250, 3001, 250)
    #     case ("wireguard", _):
    #         offered_loads = range(500 * 10**3, 5001 * 10**3, 500 * 10**3)


    # if args.command == "delay":
    #     logging = args.logging

    #     match args.scenario:
    #         case "none":
    #             duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
    #             path_segments = [PathSegment.first_direct]
    #             impairments = [ [pi] for pi in PathImpairments if pi.testcase]
    #         case "retransmissions":
    #             duts = [DuT.openvpn_tcp, DuT.streams]
    #             path_segments = [PathSegment.first_direct]
    #             impairments = [ [pi] for pi in PathImpairments if pi.testcase ]
    #         case "fec":
    #             duts = [DuT.fec]
    #             path_segments = [PathSegment.first_direct]
    #             impairments = [ [pi] for pi in PathImpairments if pi.testcase]
    #         case "multipath":
    #             duts = [DuT.multipath]
    #             path_segments = [PathSegment.first_direct, PathSegment.second_direct]
    #             impairments = [ [PathImpairments.normal, pi] for pi in PathImpairments if pi.testcase ]
    #         case "diversity":
    #             duts = [DuT.masque_paths]
    #             path_segments = list(PathSegment) #all
    #             impairments = [ [PathImpairments.high_delay, # p1
    #                              PathImpairments.normal, # p2
    #                              PathImpairments.masque, # p3
    #                              PathImpairments.normal, # p4
    #                              PathImpairments.masque, # p5
    #                              ]]
    #         case _:
    #             raise ValueError("unsupported argument")

    #     if args.duts:
    #         duts = [DuT[dut] for dut in args.duts if DuT[dut] in duts]
    #     print(f"Running with DuTs {duts}")

    #     if args.impairments:
    #         impairments = [[PathImpairments[impairment]] for impairment in args.impairments if [PathImpairments[impairment]] in impairments]
    #     print(f"Running with impairments {impairments}")

    #     steps = ["create", "run", "postprocess", "destroy"]
    #     if args.step:
    #         steps = [args.step]

    #     print(f"Running steps {steps}")

    #     for dut in duts:
    #         for path_impairments in impairments:
    #             outpath = pathlib.Path("./results") / \
    #                 args.scenario / \
    #                 DuT(dut).name / \
    #                 '-'.join([ impairment.name for impairment in path_impairments ])
    #             pathconfigs = list(zip(
    #                 path_segments,
    #                 path_impairments))

    #             e = Experiment(outpath,
    #                            dut,
    #                            logging,
    #                            args.release,
    #                            pathconfigs)

    #             for step in steps:
    #                 match step:
    #                     case "create":
    #                         print(f"Initializing experiment {outpath}")

    #                         print(f"Creating experiment network for {outpath}")
    #                         e.create_network()
    #                     case "run":
    #                         print(f"Running experiment {outpath}")
    #                         e.run_delay(200)
    #                     case "postprocess":
    #                         print(f"Postprocessing experiment {outpath}")
    #                         e.postprocess_delay()
    #                         e.postprocess_loss_throughput()
    #                     case "destroy":
    #                         print(f"Destroying experiment network {outpath}")
    #                         e.destroy_network()
    #         print()
    #         print()

    # elif args.command == "throughput":
    #     duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
    #     path_segments = [PathSegment.first_direct]
    #     impairments = [ [PathImpairments.none],
    #                     [PathImpairments.random_loss],
    #                     [PathImpairments.burst_loss],
    #                     [PathImpairments.high_delay] ]
    #     steps = ["create", "run", "postprocess", "destroy"]
    #     if args.step:
    #         steps = [args.step]


    #     if args.duts:
    #         duts = [DuT[dut] for dut in args.duts if DuT[dut] in duts]
    #     print(f"Running with DuTs {duts}")

    #     if args.impairments:
    #         impairments = [[PathImpairments[impairment]] for impairment in args.impairments if [PathImpairments[impairment]] in impairments]
    #     print(f"Running with impairments {impairments}")
        
    #     logging = args.logging
        
    #     for dut in duts:
    #         for path_impairments in impairments:
    #             for offered_load in offered_loads:
    #                 outpath = pathlib.Path("./results_throughput") / \
    #                     DuT(dut).name / \
    #                     '-'.join([ impairment.name for impairment in path_impairments ]) / \
    #                     str(offered_load)
    #                 pathconfigs = list(zip(
    #                     path_segments,
    #                     path_impairments))

    #                 e = Experiment(outpath,
    #                            dut,
    #                            logging,
    #                            args.release,
    #                            pathconfigs,
    #                            rate=offered_load,
    #                            parallel=1)
    #                 for step in steps:
    #                     match step:
    #                         case "create":
    #                             print(f"Initializing experiment {outpath}")
                                
    #                             print(f"Creating experiment network for {outpath}")
    #                             e.create_network()
    #                         case "run":
    #                             print(f"Running experiment {outpath}")
    #                             e.run_delay(20)
    #                         case "postprocess":
    #                             print(f"Postprocessing experiment {outpath}")
    #                             e.postprocess_loss_throughput()
    #                         case "destroy":
    #                             print(f"Destroying experiment network {outpath}")
    #                             e.destroy_network()
    #             print()
    #             print()
                
    # elif args.command == "throughput_aggregate":
    #     duts = [DuT.wireguard, DuT.openvpn_udp, DuT.datagrams]
    #     path_segments = [PathSegment.first_direct]
    #     impairments = [ [PathImpairments.normal],
    #                     [PathImpairments.random_loss],
    #                     [PathImpairments.burst_loss],
    #                     [PathImpairments.high_delay],
    #                     [PathImpairments.none],
    #                    ]
    #     steps = ["create", "run", "postprocess", "destroy"]
    #     if args.step:
    #         steps = [args.step]
    #     if args.duts:
    #         duts = [DuT[dut] for dut in args.duts if DuT[dut] in duts]
    #     print(f"Running with DuTs {duts}")

    #     if args.impairments:
    #         impairments = [[PathImpairments[impairment]] for impairment in args.impairments if [PathImpairments[impairment]] in impairments]
    #     print(f"Running with impairments {impairments}")
        
    #     for dut in duts:
    #         for path_impairments in impairments:
    #             throughput_data = []
    #             for offered_load in offered_loads:
    #                 outpath = pathlib.Path("./results_throughput") / \
    #                     DuT(dut).name / \
    #                     '-'.join([ impairment.name for impairment in path_impairments ]) / \
    #                     str(offered_load)
    #                 pathconfigs = list(zip(
    #                     path_segments,
    #                     path_impairments))
    #                 with open(outpath / "e2e_goodput") as f:
    #                     goodput = float(f.read())
    #                 with open(outpath / "e2e_throughput") as f:
    #                     throughput = float(f.read())
    #                 throughput_data.append({'offered': throughput,
    #                                         'forwarded': goodput})

    #                 with open(pathlib.Path("./results_throughput") / \
    #                     DuT(dut).name / \
    #                     '-'.join([ impairment.name for impairment in path_impairments ]) / "throughput.csv", 'w', newline='') as f:
    #                     writer = csv.DictWriter(f, fieldnames = ["offered", "forwarded"])
    #                     writer.writeheader()
    #                     for row in throughput_data:
    #                         writer.writerow(row)

                              
