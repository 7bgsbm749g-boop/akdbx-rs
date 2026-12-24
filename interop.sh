#!/bin/bash
# usage: interop.sh TOOL ARGS...   run a tool with the Python reference
export PATH=$HOME/.cargo/bin:$PATH PYTHONPATH=/home/ubuntu/.cache/akdbx-rs-ref/akdbx/src
cd ~/.t3/projects/akdbx-rs/tools
RUSTFLAGS= timeout 1500 /home/ubuntu/projects/akdbx/.venv/bin/python "$@" 2> >(grep -v '^warning\|^ *|\|^ *-->\|^[0-9]* |\|^\.\.\.\|^ *= ' | grep . >&2)
