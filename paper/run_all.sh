#!/usr/bin/bash

set -e

./paper/scenario.py none
./paper/scenario.py retransmissions
./paper/scenario.py fec
./paper/scenario.py multipath
./paper/scenario.py diversity
