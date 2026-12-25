#!/bin/sh
# Reproduces every table and figure. Needs Python 3.11+, g++, and optionally Tamarin.
set -e; cd "$(dirname "$0")"
pip install -r requirements.txt
g++ -O3 -std=c++17 experiments/sim.cpp -o experiments/sim
python3 experiments/attacks.py; python3 experiments/bench.py; python3 experiments/device.py
python3 experiments/reputation.py; python3 experiments/run_sim.py; python3 experiments/figures.py
if command -v tamarin-prover >/dev/null; then export LC_ALL=C.UTF-8; cd formal
 for t in full tier chain; do tamarin-prover --prove $t.spthy; done; tamarin-prover --prove tier.spthy -D=NOBIND; fi
