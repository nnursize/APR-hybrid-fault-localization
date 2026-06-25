#!/usr/bin/env bash
# RQ4: How does model capacity trade off accuracy vs cost?
#      Each slot is a single-model run so fallback does not confound capacity.

set -euo pipefail

BUGS="${1:-2}"
PROJECT="${PROJECT:-Math}"
TOP_N_FILES="${TOP_N_FILES:-3}"
MODEL_FLASH_LITE="${MODEL_FLASH_LITE:-gemini-2.5-flash-lite}"
MODEL_FLASH="${MODEL_FLASH:-gemini-2.5-flash}"
MODEL_PRO="${MODEL_PRO:-gemini-2.5-pro}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain "${MODEL_FLASH_LITE}" \
  --ablation full \
  --granularity line \
  --run_tag rq4_flash_lite

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain "${MODEL_FLASH}" \
  --ablation full \
  --granularity line \
  --run_tag rq4_flash

python3 "${SCRIPT_DIR}/APR-final-v3.py" \
  --project "${PROJECT}" \
  --bug_ids ${BUGS} \
  --top_n_files "${TOP_N_FILES}" \
  --model_chain "${MODEL_PRO}" \
  --ablation full \
  --granularity line \
  --run_tag rq4_pro
