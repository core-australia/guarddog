#!/bin/bash
# evrun.sh <guarddog-src-tree> <mal|ben> <input.json> <out.jsonl>
nice -n 19 ionice -c3 docker run --rm --network none --cpus 2 --memory 3g --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,size=768m \
 --user $(id -u):$(id -g) -e HOME=/tmp -e PYTHONPATH=/g -e GUARDDOG_PARALLELISM=1 \
 -v $1:/g:ro -v /home/ben/.cache/claude-tmp/claude-1000/-home-ben-fast-orca-workspaces-cib-burbot/c541f7d9-cdeb-4cf8-914d-a7b97d90c918/scratchpad/ev:/w:ro -v /home/ben/.cache/claude-tmp/claude-1000/-home-ben-fast-orca-workspaces-cib-burbot/c541f7d9-cdeb-4cf8-914d-a7b97d90c918/scratchpad/ev/out:/o --entrypoint /opt/guarddog/bin/python cib-dep-sandbox:70dc88f02e28 -s /w/harness.py $2 /w/$3 /o/$4 2>&1 | grep -v "^Network\|^Failed\|php rules"
