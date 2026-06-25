# CS-539 APR Project: Hybrid Fault Localization

This repository contains a prototype fault-localization pipeline for the CS-539 Automated Program Repair project. The pipeline combines:

- FLACOCO spectrum-based fault localization (SBFL),
- lightweight dynamic method-entry tracing,
- Defects4J triggering tests and patch metadata,
- Gemini-family LLM reasoning,
- and evaluation scripts for the research-question experiments.

The main implementation is `APR-final-v3.py`. The research-question experiments are run through the `run-bash-rq*.sh` scripts.

## Files To Upload

Upload these files for the runnable project submission:

```text
README.md
.gitignore
requirements.txt
APR-final-v3.py
run-bash-rq1.sh
run-bash-rq2.sh
run-bash-rq3.sh
run-bash-rq4.sh
flacoco-1.0.6-jar-with-dependencies.jar
```


## File Descriptions

`APR-final-v3.py`  
Main pipeline. It runs FLACOCO, parses suspiciousness scores, optionally instruments suspicious Java files, runs the triggering Defects4J test, builds the LLM prompt, queries Gemini, parses the response, and computes Top-1/Top-3/Top-5 and EXAM metrics.

`run-bash-rq1.sh`  
Runs the main full pipeline for RQ1: hybrid SBFL + LLM fault localization.

`run-bash-rq2.sh`  
Runs the RQ2 comparison. It executes both whole-file context and top-K suspicious-line context using the same top suspicious files.

`run-bash-rq3.sh`  
Runs the RQ3 dynamic-trace ablation. It compares the full pipeline with trace injection against the no-trace configuration.

`run-bash-rq4.sh`  
Runs the RQ4 model comparison across Gemini Flash-Lite, Gemini Flash, and Gemini Pro.

`flacoco-1.0.6-jar-with-dependencies.jar`  
FLACOCO executable JAR used for SBFL suspiciousness scoring.

`requirements.txt`  
Python dependencies for running the LLM pipeline and analysis scripts.

## Prerequisites

This project was developed in Ubuntu under WSL. It is intended to run in a Linux-like environment.

Required software:

- Python 3.10 or newer
- Java 11 or newer
- Bash
- Defects4J installed locally
- Gemini API key
- FLACOCO JAR included in the repository

Python dependencies:

```bash
pip install -r requirements.txt
```

Environment variable:

```bash
export GEMINI_API_KEY="your_api_key_here"
```

Defects4J should be installed and available on `PATH`. The default code assumes checked-out bugs are stored under:

```text
~/defects4j_bugs/
```

Example checkout:

```bash
mkdir -p ~/defects4j_bugs
defects4j checkout -p Math -v 2b -w ~/defects4j_bugs/Math-2
```

For multiple bugs, repeat the checkout with the corresponding bug ID:

```bash
defects4j checkout -p Math -v 5b  -w ~/defects4j_bugs/Math-5
defects4j checkout -p Math -v 33b -w ~/defects4j_bugs/Math-33
defects4j checkout -p Math -v 70b -w ~/defects4j_bugs/Math-70
defects4j checkout -p Math -v 95b -w ~/defects4j_bugs/Math-95
```

## How To Run

### Run One Bug Directly

```bash
python3 APR-final-v3.py \
  --project Math \
  --bug_ids 2 \
  --top_n_files 3 \
  --model_chain gemini-3.1-flash-lite-preview gemini-2.5-flash gemini-2-flash \
  --ablation full \
  --granularity line \
  --run_tag single_test
```

Output files are written to:

```text
~/apr_logs/
```

### RQ1: Full Hybrid Pipeline

```bash
bash run-bash-rq1.sh "2 5 33 70 95"
```

This runs:

```text
ablation = full
granularity = line
run_tag = rq1_full_line
```

### RQ2: Whole Files vs. Top-K Suspicious Lines

```bash
bash run-bash-rq2.sh "2 33 70 95"
```

This script runs two configurations:

```text
rq2_whole_files   -> top-3 suspicious files, whole-file context
rq2_top_k_lines   -> top-10 suspicious lines selected from the same top-3 files
```

You can change the number of files and suspicious lines:

```bash
TOP_N_FILES=3 TOP_K_LINES=10 bash run-bash-rq2.sh "2 33 70 95"
```

### RQ3: Dynamic Trace Ablation

```bash
bash run-bash-rq3.sh "2 5 70 95"
```

This script runs:

```text
rq3_full_trace -> full pipeline with dynamic trace
rq3_no_trace   -> whole-file context without dynamic trace
```

### RQ4: Gemini Model Comparison

```bash
bash run-bash-rq4.sh "5 33"
```

This script runs three single-model configurations:

```text
rq4_flash_lite -> gemini-2.5-flash-lite
rq4_flash      -> gemini-2.5-flash
rq4_pro        -> gemini-2.5-pro
```

You can override model names:

```bash
MODEL_FLASH_LITE=gemini-2.5-flash-lite \
MODEL_FLASH=gemini-2.5-flash \
MODEL_PRO=gemini-2.5-pro \
bash run-bash-rq4.sh "5 33"
```

## Implementation Notes

### FLACOCO Integration

`APR-final-v3.py` runs FLACOCO with the checked-out Defects4J project path, exported test classpath, and triggering tests. FLACOCO produces JSON suspiciousness results. The script parses those results into:

- file-level suspiciousness scores,
- line-level suspiciousness scores,
- and optional method-level aggregates.

File-level scores are computed by taking the maximum suspiciousness score among the lines belonging to each Java file.

### Dynamic Trace Injection

For trace-enabled runs, the script injects method-entry logging into suspicious Java files and creates an `AprTracer.java` helper class. The triggering test is rerun, method-entry events are collected, and then the original source files are restored from backups.

The trace is intentionally lightweight. It records method entries, not variable values. This means it helps the LLM understand the executed path but does not directly show value-level divergence.

### Prompt Construction

The prompt includes:

- failing test name,
- expected/actual values when available,
- assertion line,
- stack trace,
- optional dynamic trace summary,
- suspicious source code context,
- and a strict output format for fault locations.

Depending on the ablation, the source context is either:

- complete source code of the top suspicious files,
- snippets around top suspicious lines,
- or suspicious methods.

### LLM Querying

The script uses the Google GenAI SDK. Model calls support retry and fallback behavior for transient errors such as quota exhaustion, unavailable models, 429, 503, and deadline failures.

The model chain can be set from the command line:

```bash
--model_chain gemini-3.1-flash-lite-preview gemini-2.5-flash gemini-2-flash
```

### Ground Truth and Metrics

Ground-truth lines are extracted from Defects4J patch files:

```text
~/defects4j/framework/projects/<Project>/patches/<bug_id>.src.patch
```

The exact-line metrics are strict. A prediction one line away from the ground truth is counted as a miss, even if it is semantically close.

## Reproducibility Notes

LLM outputs are not fully deterministic. Re-running the same pipeline can produce different ranked lines. This is discussed in the report, especially for near-miss cases where the model reasons about the correct region but does not predict the exact patch line.

The reported experiments mainly use Defects4J Math bugs. Results may differ for other Defects4J projects because source layout, build files, trigger tests, and Java compatibility issues vary by project.
