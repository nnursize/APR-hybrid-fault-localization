#!/usr/bin/env bash
# RQ1: Can the hybrid SBFL + LLM pipeline localize Defects4J bugs
#      at file and line granularity in a zero-shot setting?

set -euo pipefail

BUGS="${1:-2}"
PROJECT="${PROJECT:-Math}"
TOP_N_FILES="${TOP_N_FILES:-3}"
MODEL_CHAIN="${MODEL_CHAIN:-gemini-3.1-flash-lite-preview gemini-2.5-flash gemini-2-flash}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain ${MODEL_CHAIN} \
  --ablation full \
  --granularity line \
  --run_tag rq1_full_line
