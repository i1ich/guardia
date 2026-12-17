#!/usr/bin/env bash
# Builds the graph Lambda package without Docker (same approach as t4-spike/build.sh):
# manylinux wheels for Python 3.12, plus the agent package and the read tools.
# Run before `cdk synth`/`cdk deploy` whenever the agent, tools or handler change.
set -euo pipefail
cd "$(dirname "$0")"
repo=../../..

rm -rf build
pip install -r requirements.txt \
  --platform manylinux2014_x86_64 \
  --platform manylinux_2_28_x86_64 \
  --implementation cp \
  --python-version 3.12 \
  --only-binary=:all: \
  --target build
mkdir -p build/tools
cp -r "$repo/agent/src/guardia_agent" build/guardia_agent
cp "$repo/tools/__init__.py" build/tools/__init__.py
cp -r "$repo/tools/read" build/tools/read
cp graph_handler.py build/graph_handler.py
find build -name __pycache__ -type d -prune -exec rm -rf {} +
