#!/usr/bin/env bash
# RQ2: Does feeding whole suspicious files to the LLM beat the
#      top-K-lines-only context?

set -euo pipefail

BUGS="${1:-2}"
PROJECT="${PROJECT:-Math}"
TOP_N_FILES="${TOP_N_FILES:-3}"
TOP_K_LINES="${TOP_K_LINES:-10}"
MODEL_CHAIN="${MODEL_CHAIN:-gemini-3.1-flash-lite-preview gemini-2.5-flash gemini-2-flash}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain ${MODEL_CHAIN} \
  --ablation full \
  --granularity line \
  --run_tag rq2_whole_files

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --top_k_lines "${TOP_K_LINES}" \
  --model_chain ${MODEL_CHAIN} \
  --ablation lines_only \
  --granularity line \
  --run_tag rq2_top_k_lines
