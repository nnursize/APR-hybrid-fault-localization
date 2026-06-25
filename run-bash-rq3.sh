#!/usr/bin/env bash
# RQ3: Dynamic trace ablation, full hybrid pipeline vs no-trace pipeline.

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
  --run_tag rq3_full_trace

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain ${MODEL_CHAIN} \
  --ablation no_trace \
  --granularity line \
  --run_tag rq3_no_trace
