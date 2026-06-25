
import re
import os
import sys
import time
import shutil
import subprocess
import argparse
import json
from collections import Counter
from google import genai

DEFAULT_MODEL_CHAIN = [
    "gemini-3.1-flash-lite-preview",
    "gemini-2.5-flash",
    "gemini-2-flash",
]

def parse_args():
    parser = argparse.ArgumentParser(description="LLM Fault Localization (FLACOCO + Dynamic Trace)")
    parser.add_argument("--project", default="Math", help="Defects4J project name")
    parser.add_argument("--bug_ids", nargs="+", default=["2"], help="List of bug IDs, e.g., 2 5 7")
    parser.add_argument("--base_dir", default="~/defects4j_bugs", help="Parent directory of checked-out bugs")
    parser.add_argument("--top_n_files", type=int, default=3, help="Number of top suspicious files to send to LLM")
    parser.add_argument("--model", default=DEFAULT_MODEL_CHAIN[0],
                        help="First Gemini model to try. Defaults to the first model in --model_chain.")
    parser.add_argument("--model_chain", nargs="+", default=None,
                        help=("Ordered Gemini model fallback chain. Default: "
                              + " -> ".join(DEFAULT_MODEL_CHAIN)))
    parser.add_argument("--fallback_model", default="",
                        help="Legacy single fallback model. Appended only when --model_chain is omitted.")
    parser.add_argument("--flacoco_jar", default="flacoco-1.0.6-jar-with-dependencies.jar", help="Path to the Flacoco JAR file")
    parser.add_argument("--llm_retries", type=int, default=4, help="Number of retries for transient LLM errors")

    parser.add_argument(
        "--ablation",
        choices=["full", "no_trace", "lines_only", "static_only"],
        default="full",
        help=(
            "full: complete pipeline (whole files + dynamic trace). "
            "no_trace: omit dynamic-trace block (RQ3 ablation). "
            "lines_only: feed top-K suspicious lines instead of whole files (RQ2 ablation). "
            "static_only: lines_only AND no_trace (FUSE-FL-style baseline)."
        ),
    )
    parser.add_argument("--top_k_lines", type=int, default=10,
                        help="Number of top suspicious lines for lines_only/static_only ablations.")
    parser.add_argument("--granularity", choices=["line", "method"], default="line",
                        help="Evaluate and prompt for line-level or method-level fault localization.")
    parser.add_argument("--top_k_methods", type=int, default=10,
                        help="Number of suspicious methods to send for --granularity method.")
    parser.add_argument("--run_tag", default="",
                        help="Tag added to output filenames so multiple ablation runs do not collide.")
    return parser.parse_args()


def build_model_chain(args) -> list[str]:
    """Return a de-duplicated model chain in the requested order."""
    raw = args.model_chain if args.model_chain else [args.model, *DEFAULT_MODEL_CHAIN[1:]]
    if not args.model_chain and args.fallback_model:
        raw.append(args.fallback_model)
    chain = []
    for m in raw:
        if m and m not in chain:
            chain.append(m)
    return chain


#  FLACOCO SBFL Integration

def run_flacoco(project_dir: str, flacoco_jar: str) -> str:

    print("[FLACOCO] Running SBFL analysis...")
    out_dir = os.path.join(project_dir, "flacoco_out")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, "flacoco_results.json")
    flacoco_jar_abs = os.path.abspath(flacoco_jar)

    def fallback_classpath() -> str:
        entries = []
        for rel in (
            "target/classes",
            "target/test-classes",
            "target/tests",
            "build/classes",
            "build/tests",
        ):
            path = os.path.join(project_dir, rel)
            if os.path.exists(path):
                entries.append(path)

        bug_name = os.path.basename(os.path.abspath(project_dir))
        project_name = bug_name.split("-", 1)[0]
        jar_roots = [
            project_dir,
            os.path.expanduser(f"~/defects4j/framework/projects/{project_name}/lib"),
        ]
        for root in jar_roots:
            if not os.path.isdir(root):
                continue
            for cur, _, files in os.walk(root):
                for f in files:
                    if f.endswith(".jar"):
                        entries.append(os.path.join(cur, f))
        return ":".join(dict.fromkeys(entries))

    def d4j_export(prop: str) -> str:
        try:
            r = subprocess.run(
                ["bash", "-c", f"cd {project_dir} && defects4j export -p {prop} 2>/dev/null"],
                capture_output=True, text=True, errors='replace', timeout=60
            )
            return r.stdout.strip()
        except subprocess.TimeoutExpired:
            return ""

    cp_test = d4j_export("cp.test")
    if not cp_test:
        print("[FLACOCO] WARNING: cp.test empty, falling back to default classpath.")
        cp_test = fallback_classpath()
        print(f"[FLACOCO] Fallback classpath entries: {len(cp_test.split(':')) if cp_test else 0}")

    triggers_raw = d4j_export("tests.trigger")
    if not triggers_raw:
        print("[FLACOCO] ERROR: defects4j export tests.trigger returned nothing.")
        return ""
    triggers_flacoco = [t.replace("::", "#") for t in triggers_raw.splitlines() if t.strip()]
    junit4_arg = ",".join(triggers_flacoco)

    cmd = [
        "java", "-jar", flacoco_jar_abs,
        "--projectpath", project_dir,
        "--classpath", cp_test,
        "--format", "JSON",
        "-o", out_file,
        "--junit4tests", junit4_arg,
    ]

    try:
        subprocess.run(
            cmd, check=True, capture_output=True,
            cwd=project_dir,
            timeout=1800
        )
        if not os.path.exists(out_file):
            print(f"[FLACOCO] Process exited cleanly but no output file at {out_file}")
            return ""
        return out_file
    except subprocess.TimeoutExpired:
        print("[FLACOCO] TIMEOUT after 30 minutes.")
        return ""
    except subprocess.CalledProcessError as e:
        print(f"[FLACOCO] Error running analysis: {e}")
        stderr_tail = e.stderr.decode(errors='replace')[-2000:] if e.stderr else ""
        if stderr_tail:
            print(f"[FLACOCO] stderr (last 2000 chars):\n{stderr_tail}")
        return ""
    
def parse_flacoco_json(json_path: str) -> dict:
    """
    Parses Flacoco JSON output and aggregates line scores to file-level scores.
    Returns: { "Filename.java": max_ochiai_score }
    """
    if not os.path.exists(json_path):
        print(f"[FLACOCO] Output not found at {json_path}")
        return {}

    with open(json_path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    file_scores = {}

    # FORMAT 1: Flacoco outputs a flat list of suspicious statements
    if isinstance(data, list):
        for item in data:
            class_name = item.get("className") or item.get("class") or ""
            score = item.get("score", item.get("suspiciousness", 0.0))
            if not class_name:
                continue
            file_name = class_name.split('.')[-1].split('$')[0] + ".java"
            file_scores[file_name] = max(file_scores.get(file_name, 0.0), float(score))

    # FORMAT 2: Flacoco outputs a nested dictionary mapping
    elif isinstance(data, dict):
        for class_name, lines in data.items():
            file_name = class_name.split('.')[-1].split('$')[0] + ".java"
            max_score = 0.0
            if isinstance(lines, dict):
                for line, score in lines.items():
                    try:
                        max_score = max(max_score, float(score))
                    except (ValueError, TypeError):
                        pass
            file_scores[file_name] = max(file_scores.get(file_name, 0.0), max_score)

  
    file_scores.pop("AprTracer.java", None)

    return file_scores

def parse_flacoco_lines(json_path: str) -> dict:
    """
    Same Flacoco JSON, but keep line-level granularity, sorted desc by score.

    Used by the lines_only / static_only ablations (RQ2) to mimic FUSE-FL,
    which feeds only the top-K suspicious lines instead of full files.
    """
    if not os.path.exists(json_path):
        return {}

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    line_scores: dict[str, list[tuple[int, float]]] = {}

    if isinstance(data, list):
        for item in data:
            class_name = item.get("className") or item.get("class") or ""
            line = item.get("lineNumber") or item.get("line")
            score = item.get("score", item.get("suspiciousness", 0.0))
            if not class_name or line is None:
                continue
            file_name = class_name.split('.')[-1].split('$')[0] + ".java"
            try:
                line_scores.setdefault(file_name, []).append((int(line), float(score)))
            except (ValueError, TypeError):
                pass
    elif isinstance(data, dict):
        for class_name, lines in data.items():
            file_name = class_name.split('.')[-1].split('$')[0] + ".java"
            if not isinstance(lines, dict):
                continue
            for line, score in lines.items():
                try:
                    line_scores.setdefault(file_name, []).append((int(line), float(score)))
                except (ValueError, TypeError):
                    pass

    line_scores.pop("AprTracer.java", None)
    for fn in line_scores:
        line_scores[fn].sort(key=lambda x: x[1], reverse=True)
    return line_scores


def _method_name_from_signature(line: str, class_name: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith(("*", "//")):
        return None
    if "{" not in stripped or "(" not in stripped or ")" not in stripped:
        return None
    if stripped.endswith(";"):
        return None
    if not re.match(r"^(public|protected|private|static|final|synchronized|abstract|native|strictfp)\b", stripped):
        return None
    if re.match(r"^(if|for|while|switch|catch)\b", stripped):
        return None
    before_paren = stripped.split("(", 1)[0].strip()
    if "=" in before_paren:
        return None
    tokens = before_paren.split()
    if not tokens:
        return None
    name = tokens[-1]
    if name in {"if", "for", "while", "switch", "catch", "new"}:
        return None
    return name


def extract_java_methods(content: str, file_name: str) -> list[dict]:
    """
    Lightweight Java method extraction for Defects4J-style source files.
    Returns dicts with name/start/end/body. 
    """
    lines = content.splitlines()
    class_name = os.path.splitext(os.path.basename(file_name))[0]
    methods = []
    i = 0
    while i < len(lines):
        line = lines[i]
        name = _method_name_from_signature(line, class_name)
        if not name:
            i += 1
            continue

        start = i + 1
        depth = line.count("{") - line.count("}")
        j = i
        while depth > 0 and j + 1 < len(lines):
            j += 1
            depth += lines[j].count("{") - lines[j].count("}")
        end = j + 1
        body = "\n".join(f"{n+1:4d}: {lines[n]}" for n in range(i, j + 1))
        methods.append({
            "name": name,
            "start": start,
            "end": end,
            "body": body,
            "key": f"{os.path.basename(file_name)}::{name}",
        })
        i = j + 1
    return methods


def find_method_for_line(methods: list[dict], line_no: int | str) -> dict | None:
    try:
        line_int = int(line_no)
    except (TypeError, ValueError):
        return None
    for m in methods:
        if m["start"] <= line_int <= m["end"]:
            return m
    return None


def build_method_scores(line_scores: dict, all_java_files: dict) -> dict[str, list[dict]]:
    """
    Aggregate Flacoco suspicious lines to method-level candidates:
    Score is max Ochiai among suspicious lines inside the method.
    """
    method_scores: dict[str, list[dict]] = {}
    method_cache: dict[str, list[dict]] = {}
    for fname, items in line_scores.items():
        path = all_java_files.get(fname)
        if not path or not os.path.exists(path):
            continue
        try:
            content = load_java_file(path)
        except OSError:
            continue
        methods = extract_java_methods(content, fname)
        method_cache[fname] = methods
        by_key = {}
        for ln, score in items:
            method = find_method_for_line(methods, ln)
            if not method:
                continue
            rec = by_key.setdefault(method["key"], {**method, "score": 0.0, "suspicious_lines": []})
            rec["score"] = max(rec["score"], float(score))
            rec["suspicious_lines"].append((int(ln), float(score)))
        ranked = sorted(by_key.values(), key=lambda m: m["score"], reverse=True)
        if ranked:
            method_scores[fname] = ranked
    return method_scores

#  Dynamic Trace & JUnit Parsing
def parse_junit_trace(raw_output: str) -> dict:
    trace = {
        "test_name": "",
        "expected": "N/A",
        "actual": "N/A",
        "stack_trace": raw_output,
        "assertion_line": "N/A",
        "suspicious_files": []
    }

    test_match = re.search(r"--- ([\w.:]+)", raw_output)
    if test_match:
        trace["test_name"] = test_match.group(1)

    expected_actual = re.search(
        r"expected[=:<]+\s*([^\s,]+).*?(?:but was|actual)[=:<]+\s*([^\s\n]+)",
        raw_output, re.IGNORECASE
    )
    if expected_actual:
        trace["expected"] = expected_actual.group(1).strip("<>")
        trace["actual"] = expected_actual.group(2).strip("<>")
    else:
        error_match = re.search(r"AssertionFailedError:\s*(.+)", raw_output)
        if error_match:
            trace["actual"] = f"Failed condition state: {error_match.group(1).strip()}"
            trace["expected"] = "Assertion condition to evaluate to true/valid"

    file_matches = re.findall(r"at [\w.]+\(([\w.]+\.java):(\d+)\)", raw_output)
    files_set = set()
    for fname, line_num in file_matches:
        files_set.add(fname)
        if trace["assertion_line"] == "N/A":
            trace["assertion_line"] = line_num
    trace["suspicious_files"] = list(files_set)

    print(f"[TRACE PARSER] Test: {trace['test_name']}")
    print(f"[TRACE PARSER] Expected: {trace['expected']}, Actual: {trace['actual']}")
    print(f"[TRACE PARSER] Suspicious files from stack trace: {trace['suspicious_files']}")
    return trace

def load_java_file(file_path: str) -> str:
    with open(file_path, "r", encoding="utf-8") as f:
        return f.read()

def load_dynamic_trace(file_path: str) -> list[str]:
    if not os.path.exists(file_path):
        return []
    with open(file_path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


#  Prompt Construction
def _build_files_block(top_files: list[tuple], file_contents: dict) -> str:
    """Whole-file context (the paper's main pipeline)."""
    block = ""
    for rank, (fname, score) in enumerate(top_files, 1):
        content = file_contents.get(fname, "[File content unavailable]")
        block += f"\n### File {rank}: {fname} (Ochiai score: {score:.4f})\n"
        numbered = "\n".join(f"{i+1:4d}: {line}" for i, line in enumerate(content.splitlines()))
        block += f"```java\n{numbered}\n```\n"
    return block


def _build_lines_only_block(top_lines: list[tuple], file_contents: dict, ctx: int = 2) -> str:
    """
    Top-K suspicious lines context (FUSE-FL style — RQ2 ablation).
    'top_lines' is a list of (filename, line_no, score) sorted desc by score.
    For each entry i include `ctx` lines of surrounding context so the LLM
    can still parse the snippet syntactically.
    """
    block = ""
    for rank, (fname, line_no, score) in enumerate(top_lines, 1):
        content = file_contents.get(fname)
        if content is None:
            block += (
                f"\n### Snippet {rank}: {fname}:{line_no} (Ochiai score: {score:.4f})\n"
                f"[File content unavailable]\n"
            )
            continue
        lines = content.splitlines()
        lo = max(0, line_no - 1 - ctx)
        hi = min(len(lines), line_no + ctx)
        snippet = "\n".join(f"{i+1:4d}: {lines[i]}" for i in range(lo, hi))
        block += (
            f"\n### Snippet {rank}: {fname}:{line_no} (Ochiai score: {score:.4f})\n"
            f"```java\n{snippet}\n```\n"
        )
    return block


def _build_methods_block(top_methods: list[dict]) -> str:
    """Method-level context for FlexFL-style granularity comparison."""
    block = ""
    for rank, method in enumerate(top_methods, 1):
        suspicious = ", ".join(
            f"{ln}:{score:.4f}" for ln, score in method.get("suspicious_lines", [])[:8]
        )
        block += (
            f"\n### Method {rank}: {method['key']} "
            f"(lines {method['start']}-{method['end']}, score: {method['score']:.4f})\n"
            f"Suspicious lines: {suspicious or 'N/A'}\n"
            f"```java\n{method['body']}\n```\n"
        )
    return block


def build_cot_prompt(
    top_files: list[tuple],
    file_contents: dict,
    trace: dict,
    *,
    ablation: str = "full",
    top_lines: list[tuple] = None,
    granularity: str = "line",
    top_methods: list[dict] = None,
) -> str:

    use_trace = ablation in ("full", "lines_only")
    use_full_files = ablation in ("full", "no_trace")

    if granularity == "method":
        files_block = _build_methods_block(top_methods or [])
        files_header = "### Top-K Suspicious Methods (Line Scores Aggregated by Method)"
        target_instruction = (
            "5. After full reasoning, commit to the 5 most likely buggy methods in ranked order. "
            "Include the best line inside each method when possible."
        )
        output_contract = """FAULT_FILE: <filename>
FAULT_METHOD_1: <method name>
FAULT_LINE_1: <single integer inside FAULT_METHOD_1 if known, otherwise N/A>
FAULT_METHOD_2: <method name>
FAULT_LINE_2: <single integer or N/A>
FAULT_METHOD_3: <method name>
FAULT_LINE_3: <single integer or N/A>
FAULT_METHOD_4: <method name>
FAULT_LINE_4: <single integer or N/A>
FAULT_METHOD_5: <method name>
FAULT_LINE_5: <single integer or N/A>
CONFIDENCE: <High|Medium|Low>"""
    elif use_full_files:
        files_block = _build_files_block(top_files, file_contents)
        files_header = "### Suspicious Files (Ranked by FLACOCO Ochiai Score)"
        target_instruction = "5. After full reasoning, commit to the 5 most likely buggy lines in ranked order."
        output_contract = """FAULT_FILE: <filename>
FAULT_LINE_1: <single integer, e.g. 268 - the single most likely buggy line>
FAULT_LINE_2: <single integer>
FAULT_LINE_3: <single integer>
FAULT_LINE_4: <single integer>
FAULT_LINE_5: <single integer>
CONFIDENCE: <High|Medium|Low>"""
    else:
        files_block = _build_lines_only_block(top_lines or [], file_contents)
        files_header = "### Top-K Suspicious Lines (Ranked by FLACOCO Ochiai Score)"
        target_instruction = "5. After full reasoning, commit to the 5 most likely buggy lines in ranked order."
        output_contract = """FAULT_FILE: <filename>
FAULT_LINE_1: <single integer, e.g. 268 - the single most likely buggy line>
FAULT_LINE_2: <single integer>
FAULT_LINE_3: <single integer>
FAULT_LINE_4: <single integer>
FAULT_LINE_5: <single integer>
CONFIDENCE: <High|Medium|Low>"""

    def summarize_trace(dynamic_trace: list[str]) -> str:
        counts = Counter()
        for entry in dynamic_trace:
            match = re.search(r"Entered method: (\w+)", entry)
            if match:
                counts[match.group(1)] += 1
        if not counts:
            return "### Method Call Frequency\nNo dynamic trace available.\n"
        lines = [f"  {method}: called {n} times" for method, n in counts.most_common()]
        return "### Method Call Frequency Summary\n" + "\n".join(lines) + "\n"

    if use_trace:
        trace_section = (
            f"### Dynamic Execution Trace (Extracted from JUnit)\n"
            f"- Failing Test: {trace['test_name']}\n"
            f"- Expected Value: {trace['expected']}\n"
            f"- Actual Value: {trace['actual']}\n"
            f"- Assertion Failure Line: {trace['assertion_line']}\n\n"
            f"{summarize_trace(trace['dynamic_trace'])}\n\n"
            f"### Stack Trace\n{trace['stack_trace']}\n"
        )
    else:
        trace_section = (
            f"### Failing Test\n"
            f"- Test: {trace['test_name']}\n"
            f"- (Dynamic-trace block intentionally omitted for this run.)\n"
        )

    return f"""System Role: You are an expert enterprise Java debugger.

Task: Act as a code interpreter. Mentally simulate the execution step-by-step, track variable states, and identify the EXACT fault location causing the divergence described below.

{trace_section}

{files_header}
{files_block}

### Reasoning Instructions
1. Trace the execution path from the failing test down through the stack.
2. Pay special attention to bound-calculation methods like getSupportLowerBound,
   getSupportUpperBound, getLowerDomain, and getUpperDomain.
3. Identify where the actual value diverges from the expected value.
4. Think step-by-step before committing to a location.
{target_instruction}

### Output Format
Produce the REASONING section first. Only after finishing the reasoning, write
the fault locations.

REASONING:
<step-by-step analysis>

{output_contract}
"""

#  LLM Query & Response Parsing
def query_llm(prompt: str, client, model_chain: list[str], max_retries: int = 4) -> dict:
   
    transient_markers = ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED",
                         "DEADLINE_EXCEEDED", "high demand")
    attempts = []

    def _one_call(target_model: str) -> tuple[str, str]:
        print(f"\n[LLM] Sending prompt to {target_model}...")
        from google.genai import types as _genai_types
        cfg = _genai_types.GenerateContentConfig(
            max_output_tokens=65536,
            temperature=0.1,
            thinking_config=_genai_types.ThinkingConfig(thinking_budget=8192),
        )
        for attempt in range(1, max_retries + 1):
            try:
                response = client.models.generate_content(
                    model=target_model, contents=prompt, config=cfg
                )
                text = response.text or ""
                return text, "" if text else "empty_response"
            except Exception as e:
                err_str = str(e)
                if "404" in err_str or "NOT_FOUND" in err_str:
                    print(f"[LLM] {target_model} returned 404 NOT_FOUND. {err_str[:200]}")
                    return "", "404"
                is_transient = any(m in err_str for m in transient_markers)
                if attempt < max_retries and is_transient:
                    suggested = 0
                    m = re.search(r"retryDelay['\"]?\s*:\s*['\"](\d+)s", err_str)
                    if m:
                        suggested = int(m.group(1))
                    backoff = max(2 ** attempt, suggested + 2)
                    print(f"[LLM] Transient error (attempt {attempt}/{max_retries}): {err_str[:200]}")
                    print(f"[LLM] Retrying in {backoff}s...")
                    time.sleep(backoff)
                    continue
                print(f"[LLM] ERROR (attempt {attempt}/{max_retries}): {err_str}")
                return "", "transient_exhausted" if is_transient else "fatal"
        return "", "transient_exhausted"

    for target_model in model_chain:
        text, status = _one_call(target_model)
        attempts.append({"model": target_model, "status": status or "ok"})
        if text:
            return {"text": text, "model": target_model, "attempts": attempts}
        if status == "fatal":
            raise LLMUnavailableError(attempts)
        print(f"[LLM] {target_model} did not produce a usable response ({status}); trying next model.")

    raise LLMUnavailableError(attempts)

def parse_llm_response(response_text: str) -> dict:
    result = {
        "fault_file": "N/A",
        "fault_lines": [],
        "fault_methods": [],
        "confidence": "N/A",
        "reasoning": ""
    }

    if not response_text:
        return result


    m = re.search(
        r"REASONING\s*:\s*(.*?)(?=^\s*FAULT_FILE\s*:|\Z)",
        response_text, flags=re.DOTALL | re.MULTILINE | re.IGNORECASE,
    )
    if m:
        result["reasoning"] = m.group(1).strip()

    for line in response_text.splitlines():
        line = line.lstrip("#").strip()
        parts = line.split(":", 1)
        if len(parts) > 1:
            val = parts[1].strip()
            if line.startswith("FAULT_FILE:"):
                result["fault_file"] = val
            elif line.startswith("FAULT_METHOD_") and val:
                method = val.split("(", 1)[0].strip()
                method = method.split()[-1] if method.split() else method
                if "::" not in method:
                    method = method.rsplit(".", 1)[-1].rsplit("#", 1)[-1]
                if method.upper() != "N/A":
                    result["fault_methods"].append(method)
            elif line.startswith("FAULT_LINE_") and val:
                # LLMs sometimes write "Line 268", "268 (in foo())", or "268, 269".
                # Extract the first integer so it compares cleanly with ground truth.
                m = re.search(r'\d+', val)
                if m:
                    result["fault_lines"].append(m.group(0))
                else:
                    result["fault_lines"].append(val)
            elif line.startswith("CONFIDENCE:"):
                result["confidence"] = val

    return result


#  Evaluation Metrics

def compute_exam_score(ranked_lines, ground_truth_lines, total_lines: int) -> float:
    """EXAM = rank of first correct line / total lines. 1.0 if no hit."""
    if not ground_truth_lines:
        return 1.0
    if isinstance(ground_truth_lines, str):
        ground_truth_lines = [ground_truth_lines]
    gt_set = set(ground_truth_lines)
    for i, line in enumerate(ranked_lines, 1):
        if line in gt_set:
            return i / max(total_lines, 1)
    return 1.0

def compute_top_n_accuracy(predicted_lines, ground_truth_lines, n: int) -> bool:
    """HIT if any predicted line in top-N matches any ground-truth line."""
    if not ground_truth_lines:
        return False
    if isinstance(ground_truth_lines, str):
        ground_truth_lines = [ground_truth_lines]
    gt_set = set(ground_truth_lines)
    return any(p in gt_set for p in predicted_lines[:n])

#  Instrumentation & Test Execution
def detect_base_package(project_dir: str) -> str:
    """
    Walk the source tree to find the deepest package directory that every
    main source file shares. Returns a slash-separated path like
    'org/apache/commons/math3' or 'org/apache/commons/math' (older bugs).

    Falls back to 'org/apache/commons/math3' if detection fails.
    """
    src_root = None
    props_path = os.path.join(project_dir, "defects4j.build.properties")
    if os.path.exists(props_path):
        try:
            with open(props_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("d4j.dir.src.classes="):
                        rel = line.split("=", 1)[1].strip()
                        cand = os.path.join(project_dir, rel)
                        if os.path.isdir(cand):
                            src_root = cand
                        break
        except OSError:
            pass

    if not src_root:
        candidates = [
            os.path.join(project_dir, "src/main/java"),
            os.path.join(project_dir, "src/java"),
        ]
        for c in candidates:
            if not os.path.isdir(c):
                continue
            has_java = False
            for _, _, files in os.walk(c):
                if any(f.endswith(".java") for f in files):
                    has_java = True
                    break
            if has_java:
                src_root = c
                break
        if not src_root:
            src_root = next((c for c in candidates if os.path.isdir(c)), None)
    if not src_root:
        return "org/apache/commons/math3"

    # Find all directories containing .java files; take the common prefix
    java_dirs = set()
    for root, _, files in os.walk(src_root):
        if any(f.endswith(".java") for f in files):
            rel = os.path.relpath(root, src_root)
            if rel and rel != ".":
                java_dirs.add(rel.replace(os.sep, "/"))

    if not java_dirs:
        return "org/apache/commons/math3"

    split_paths = [p.split("/") for p in java_dirs]
    common = []
    for parts in zip(*split_paths):
        if len(set(parts)) == 1:
            common.append(parts[0])
        else:
            break
    if not common:
        return "org/apache/commons/math3"
    return "/".join(common)


def inject_trace_statements(file_path: str, tracer_fqn: str = "org.apache.commons.math3.AprTracer") -> str:
    
    backup_path = file_path + ".bak"

    # Safe backup: restore if a previous run crashed unexpectedly
    if os.path.exists(backup_path):
        shutil.copy2(backup_path, file_path)
    else:
        shutil.copy2(file_path, backup_path)

    with open(file_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    instrumented_lines = []

    # Bulletproof regex:
    #   1. Anchored at start of line (after optional whitespace)
    #   2. Requires public/protected/private 
    #   3. Requires at least one "word + space" (the return type, e.g. "void ",
    #      "double ", "<T> ")
    #   4. Method name must be lowercase (Java convention) 
    #   5. Must end with `{` on this line (skips abstract/native methods ending in `;`)
    method_pattern = re.compile(
        r'^\s*(?:public|protected|private)\s+(?:[\w\<\>\[\],\s]+?\s+)([a-z]\w*)\s*\([^)]*\)[^{;]*\{'
    )

    for line in lines:
        instrumented_lines.append(line)
        match = method_pattern.search(line)

        # Skip single-line methods (e.g., one-line getters: `public int x() { return x; }`)
        if match and "}" not in line:
            method_name = match.group(1)
            trace_stmt = f'        {tracer_fqn}.log("{method_name}");\n'
            instrumented_lines.append(trace_stmt)

    with open(file_path, "w", encoding="utf-8") as f:
        f.writelines(instrumented_lines)
    return backup_path


def write_apr_tracer_helper(project_dir: str, package_path: str = "org/apache/commons/math3") -> str:
    """
    AprTracer.java into the project so injected code can call it
    by FQN.
    Returns the created file path so can delete it during cleanup.
    """
    src_root = None
    props_path = os.path.join(project_dir, "defects4j.build.properties")
    if os.path.exists(props_path):
        try:
            with open(props_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("d4j.dir.src.classes="):
                        rel = line.split("=", 1)[1].strip()
                        cand = os.path.join(project_dir, rel)
                        if os.path.isdir(cand):
                            src_root = cand
                        break
        except OSError:
            pass
    if not src_root:
        candidates = [
            os.path.join(project_dir, "src/main/java"),
            os.path.join(project_dir, "src/java"),
        ]
        for c in candidates:
            if not os.path.isdir(c):
                continue
            has_java = False
            for _, _, files in os.walk(c):
                if any(f.endswith(".java") for f in files):
                    has_java = True
                    break
            if has_java:
                src_root = c
                break
        if not src_root:
            src_root = next((c for c in candidates if os.path.isdir(c)), candidates[0])
    dest_dir = os.path.join(src_root, package_path)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, "AprTracer.java")
    package_name = package_path.replace("/", ".")
    tracer_src = f'''package {package_name};

public final class AprTracer {{
    private static java.io.PrintWriter OUT;
    private static final Object LOCK = new Object();
    static {{
        try {{
            OUT = new java.io.PrintWriter(
                new java.io.BufferedWriter(
                    new java.io.FileWriter("dynamic_trace.txt", true), 65536),
                false);
            Runtime.getRuntime().addShutdownHook(new Thread() {{
                public void run() {{
                    try {{ if (OUT != null) OUT.close(); }} catch (Throwable t) {{}}
                }}
            }});
        }} catch (Throwable t) {{ OUT = null; }}
    }}
    private AprTracer() {{}}
    public static void log(String methodName) {{
        java.io.PrintWriter o = OUT;
        if (o == null) return;
        try {{
            synchronized (LOCK) {{
                o.print("[DYNAMIC_TRACE] Entered method: ");
                o.println(methodName);
            }}
        }} catch (Throwable t) {{ /* never throw from trace */ }}
    }}
}}
'''
    with open(dest, "w", encoding="utf-8") as f:
        f.write(tracer_src)
    return dest

def run_defects4j_test(project_dir: str) -> str:
    """Recompile instrumented source and run only the trigger test ."""
    print("[EXECUTION] Recompiling and running Defects4J tests with Trace Injection...")
    trace_file = os.path.join(project_dir, "dynamic_trace.txt")
    if os.path.exists(trace_file):
        os.remove(trace_file)

    # Get triggering test, faster than the full suite
    try:
        r = subprocess.run(
            ["bash", "-c", f"cd {project_dir} && defects4j export -p tests.trigger 2>/dev/null"],
            capture_output=True, text=True, errors='replace', timeout=60
        )
        trigger = r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""
    except subprocess.TimeoutExpired:
        trigger = ""

    if trigger:
        test_cmd = f"defects4j test -t {trigger}"
        print(f"[EXECUTION] Running single test: {trigger}")
    else:
        print("[EXECUTION] WARNING: could not get trigger, running full test suite")
        test_cmd = "defects4j test"

    result = subprocess.run(
        ["bash", "-c", f"cd {project_dir} && defects4j compile && {test_cmd}"],
        capture_output=True, text=True, errors='replace',
        timeout=1800
    )

    if "BUILD FAILED" in result.stdout or "BUILD FAILED" in result.stderr:
        print("[CRITICAL ERROR] Compilation failed! Compiler output:")
        error_log = result.stdout if "BUILD FAILED" in result.stdout else result.stderr
        print(error_log.strip()[-2500:])
        return ""

    failing_tests_path = os.path.join(project_dir, "failing_tests")
    stack_trace = ""
    if os.path.exists(failing_tests_path):
        with open(failing_tests_path, "r", encoding="utf-8", errors='replace') as f:
            stack_trace = f.read()

    dynamic_trace = ""
    if os.path.exists(trace_file):
        with open(trace_file, "r", encoding="utf-8", errors='replace') as f:
            dynamic_trace = f.read()
    return stack_trace + "\n" + dynamic_trace

def restore_original_file(file_path: str, backup_path: str):
    if os.path.exists(backup_path):
        shutil.move(backup_path, file_path)

def get_d4j_ground_truth(project: str, bug_id: str, bug_dir: str) -> list:
    """
    Return the list of line numbers that were modified to fix the bug.

    Defects4J stores the fix as a unified diff at:
        <D4J_HOME>/framework/projects/<Project>/patches/<bugId>.src.patch

    The patch is "from fixed -> buggy" (applying it reverts the fix).
    The line numbers we care about are the `+` side 
    """
    candidates = [
        os.path.expanduser(f"~/defects4j/framework/projects/{project}/patches/{bug_id}.src.patch"),
        os.path.expanduser(f"~/defects4j/framework/projects/{project}/patches/{bug_id}.patch"),
        os.path.join(bug_dir, "bugs.patch"),
    ]
    patch_path = next((p for p in candidates if os.path.exists(p)), None)
    if not patch_path:
        print(f"[GROUND TRUTH] No patch file found. Tried: {candidates}")
        return []

    with open(patch_path, "r", encoding="utf-8", errors='replace') as f:
        content = f.read()

    ground_truth_lines = []
    current_new_line = None
    for line in content.splitlines():
        hunk = re.match(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@', line)
        if hunk:
            current_new_line = int(hunk.group(1))
            continue
        if current_new_line is None:
            continue
        if line.startswith('+++'):
            continue
        if line.startswith('+'):
            ground_truth_lines.append(str(current_new_line))
            current_new_line += 1
        elif line.startswith('-') and not line.startswith('---'):
            pass  # deletion — doesn't advance the new-side counter
        else:
            # context line or blank
            current_new_line += 1

    if not ground_truth_lines:
        # Fall back to just the hunk start lines if line-by-line parsing fails
        ground_truth_lines = re.findall(r'@@ -\d+(?:,\d+)? \+(\d+)', content)

    return ground_truth_lines


def get_d4j_ground_truth_locations(project: str, bug_id: str, bug_dir: str) -> list[dict]:
    """Return buggy-side patch locations as {file, line} records."""
    candidates = [
        os.path.expanduser(f"~/defects4j/framework/projects/{project}/patches/{bug_id}.src.patch"),
        os.path.expanduser(f"~/defects4j/framework/projects/{project}/patches/{bug_id}.patch"),
        os.path.join(bug_dir, "bugs.patch"),
    ]
    patch_path = next((p for p in candidates if os.path.exists(p)), None)
    if not patch_path:
        print(f"[GROUND TRUTH] No patch file found. Tried: {candidates}")
        return []

    with open(patch_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    locations = []
    current_file = ""
    current_new_line = None
    for line in content.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            path = re.sub(r"^[ab]/", "", path)
            current_file = os.path.basename(path)
            continue
        hunk = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if hunk:
            current_new_line = int(hunk.group(1))
            continue
        if current_new_line is None:
            continue
        if line.startswith("+++"):
            continue
        if line.startswith("+"):
            locations.append({"file": current_file, "line": str(current_new_line)})
            current_new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            pass
        else:
            current_new_line += 1

    if not locations:
        locations = [{"file": "", "line": ln} for ln in re.findall(r"@@ -\d+(?:,\d+)? \+(\d+)", content)]
    return locations

def patch_build_for_modern_java(project_dir: str):
    """
    Older Defects4J bugs (Math 1-40, Lang 1-20, etc.) target Java 1.5 bytecode,
    which modern javac (Java 9+) refuses to compile. Patch Ant/Maven build
    files and common project .properties files to bump source/target 1.5 to
    1.6 (oldest still accepted by Java 11 javac).

    """
    patched_any = False
    for build_name in ("build.xml", "maven-build.xml", "default.properties", "build.properties"):
        build_file = os.path.join(project_dir, build_name)
        if not os.path.exists(build_file):
            continue
        try:
            with open(build_file, "r", encoding="utf-8", errors='replace') as f:
                content = f.read()
        except OSError:
            continue

        new_content = content
        # Form 1: <javac source="1.5" target="1.5"> directly on the task.
        new_content = re.sub(r'(source\s*=\s*["\'])(?:1\.)?5(["\'])', r'\g<1>1.6\g<2>', new_content)
        new_content = re.sub(r'(target\s*=\s*["\'])(?:1\.)?5(["\'])', r'\g<1>1.6\g<2>', new_content)
        # Form 2: <property name="compile.source" value="1.5"/> + javac source="${compile.source}".
        # Older Math bugs (5/8/20/33/50/70/89) use this indirection — Form 1
        # never matches them, so without this, hit "Source option 5 is no
        # longer supported" on Java 11.
        new_content = re.sub(
            r'(<property\s+name\s*=\s*["\'](?:compile|javac|build)\.(?:source|target)["\']\s+value\s*=\s*["\'])(?:1\.)?5(["\'][^>]*/?>)',
            r'\g<1>1.6\g<2>', new_content,
        )
        # Form 3: Ant properties files, e.g. Commons Lang:
        #   compile.source = 1.5
        #   compile.target = 1.5
        new_content = re.sub(
            r'^(\s*(?:compile|javac|build)\.(?:source|target)\s*[:=]\s*)(?:1\.)?5(\s*)$',
            r'\g<1>1.6\g<2>',
            new_content,
            flags=re.MULTILINE,
        )

        if new_content != content:
            try:
                with open(build_file, "w", encoding="utf-8") as f:
                    f.write(new_content)
                patched_any = True
            except OSError:
                pass
    if patched_any:
        print("[BUILD PATCH] Bumped source/target 1.5 -> 1.6 for modern javac compatibility")


def normalize_source_encodings(project_dir: str) -> int:
    """
    Defects4J's framework build invokes javac without an explicit encoding,
    so javac defaults to UTF-8. 
    Re-encode any non-UTF-8 .java file under the project to UTF-8 in place.
    Idempotent — files that are already valid UTF-8 are skipped.
    Returns the number of files converted.
    """
    converted = 0
    for root, _, files in os.walk(project_dir):
        for f in files:
            if not f.endswith(".java"):
                continue
            path = os.path.join(root, f)
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            try:
                data.decode("utf-8")
                continue  # already UTF-8
            except UnicodeDecodeError:
                pass
            try:
                text = data.decode("latin-1")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                converted += 1
            except (UnicodeDecodeError, OSError):
                pass
    if converted:
        print(f"[ENCODING] Re-encoded {converted} non-UTF-8 .java file(s) to UTF-8")
    return converted


def has_defects4j_checkout(project_dir: str) -> bool:
    """Heuristic check that a directory is a real Defects4J checkout."""
    if not os.path.isdir(project_dir):
        return False
    for marker in ("build.xml", "pom.xml", "defects4j.build.properties"):
        if os.path.exists(os.path.join(project_dir, marker)):
            return True
    for root, _, files in os.walk(project_dir):
        if "flacoco_out" in root.split(os.sep):
            continue
        if any(f.endswith(".java") for f in files):
            return True
    return False


#  Main Pipeline (per bug)
def run_pipeline(project: str, bug_id: str, base_dir: str, top_n: int,
                 model_chain: list[str], flacoco_jar: str, client, llm_retries: int,
                 ablation: str = "full", top_k_lines: int = 10,
                 granularity: str = "line", top_k_methods: int = 10) -> dict:
    bug_name = f"{project}-{bug_id}"
    bug_dir = os.path.expanduser(os.path.join(base_dir, bug_name))

    print(f"\n{'='*60}\nProcessing {bug_name}\n{'='*60}")

    if not has_defects4j_checkout(bug_dir):
        print(f"[ERROR] {bug_dir} is not a complete Defects4J checkout.")
        print("[ERROR] Expected Java sources and build metadata, but found only generated/empty content.")
        print(f"[HINT] Recreate it with: defects4j checkout -p {project} -v {bug_id}b -w {bug_dir}")
        return None

    # Clean leftover instrumentation from a previous crashed run. If AprTracer.java
    # stays in the tree, FLACOCO scores it (it's called by every instrumented method)
    # and it pushes the real buggy file out of the top-N ranking.
    for leftover in subprocess.run(
        ["bash", "-c", f"find {bug_dir} -name 'AprTracer.java' -o -name '*.bak'"],
        capture_output=True, text=True, errors='replace'
    ).stdout.splitlines():
        if leftover.strip():
            try:
                if leftover.endswith('.bak'):
                    # Restore .bak -> original
                    orig = leftover[:-4]
                    shutil.move(leftover, orig)
                else:
                    os.remove(leftover)
            except OSError:
                pass

    # Patch build.xml if it targets Java 1.5 (old Math/Lang bugs)
    patch_build_for_modern_java(bug_dir)

    # Re-encode Latin-1 source files to UTF-8 (Math-20/33 crash javac otherwise).
    normalize_source_encodings(bug_dir)

    print("[INIT] Compiling raw project for FLACOCO bytecode analysis...")
    compile_result = subprocess.run(
        ["bash", "-c", f"cd {bug_dir} && defects4j compile"],
        capture_output=True, text=True, errors="replace", timeout=1800,
    )
    if compile_result.returncode != 0:
        print("[CRITICAL ERROR] Raw project compilation failed before FLACOCO.")
        output = (compile_result.stdout or "") + "\n" + (compile_result.stderr or "")
        print(output.strip()[-2500:])
        return None

    #  Run FLACOCO to get File-Level Ochiai Scores
    flacoco_json = run_flacoco(bug_dir, flacoco_jar)
    file_scores = parse_flacoco_json(flacoco_json)
    # Line-level scores are needed for the lines_only / static_only ablations
    line_scores = parse_flacoco_lines(flacoco_json)

    # Find all Java source files 
    all_java_files = {}
    for root, _, files in os.walk(bug_dir):
        for f in files:
            if f.endswith(".java") and "test" not in root.lower():
                full_path = os.path.join(root, f)
                all_java_files[f] = full_path

    if not all_java_files:
        print("[ERROR] No Java source files found.")
        return None

    # which files to instrument 
    suspicious_fnames = set()
    if file_scores:
        for fname, _ in sorted(file_scores.items(), key=lambda x: x[1], reverse=True)[:top_n]:
            suspicious_fnames.add(fname)

    files_to_instrument = {
        fname: path for fname, path in all_java_files.items()
        if fname in suspicious_fnames
    }

    tracer_path = None
    backups = {}
    if files_to_instrument:
        base_pkg_path = detect_base_package(bug_dir)
        tracer_fqn = base_pkg_path.replace("/", ".") + ".AprTracer"
        print(f"[INSTRUMENT] Injecting trace into {len(files_to_instrument)} "
              f"suspicious files (not all {len(all_java_files)} files)")
        print(f"[INSTRUMENT] Detected base package: {tracer_fqn}")
        tracer_path = write_apr_tracer_helper(bug_dir, package_path=base_pkg_path)
        for fname, path in files_to_instrument.items():
            backups[path] = inject_trace_statements(path, tracer_fqn=tracer_fqn)
    else:
        print("[INSTRUMENT] No suspicious files identified. Skipping dynamic trace.")

    # Run tests and collect traces
    try:
        raw_output = run_defects4j_test(bug_dir)
        trace = parse_junit_trace(raw_output)
        trace["dynamic_trace"] = load_dynamic_trace(os.path.join(bug_dir, "dynamic_trace.txt"))
    finally:
        #restore source files + delete tracer helper 
        for path, backup in backups.items():
            restore_original_file(path, backup)
        if tracer_path and os.path.exists(tracer_path):
            try:
                os.remove(tracer_path)
            except OSError:
                pass

    project_basenames = set(all_java_files.keys())
    trace["suspicious_files"] = [f for f in trace["suspicious_files"] if f in project_basenames]

    if not file_scores:
        print("[WARNING] No FLACOCO scores available. Falling back to stack trace files.")
        file_scores = {f: 1.0 for f in trace["suspicious_files"]}
        if not file_scores:
            print("[ERROR] No project files in stack trace either. Giving up.")
            return None

    #  Select Top-N files based on FLACOCO Ochiai Scores 
    sorted_all_files = sorted(file_scores.items(), key=lambda x: x[1], reverse=True)
    sorted_files = sorted_all_files[:top_n]
    print(f"\n[SBFL-RANK] Top-{top_n} suspicious files (via FLACOCO):")
    for i, (fname, score) in enumerate(sorted_files, 1):
        print(f"  #{i}: {fname} (Ochiai score={score:.4f})")

    # Build prompt and query LLM 
    source_contents = {
        fname: load_java_file(all_java_files[fname])
        for fname, _ in sorted_files if fname in all_java_files
    }
    top_lines = []
    if ablation in ("lines_only", "static_only"):
        top_files_set = {fname for fname, _ in sorted_files}
        flat = []
        for fname, items in line_scores.items():
            if fname in top_files_set:
                for ln, sc in items:
                    flat.append((fname, ln, sc))
        flat.sort(key=lambda t: t[2], reverse=True)
        top_lines = flat[:top_k_lines]
        print(f"[ABLATION:{ablation}] Selected top-{len(top_lines)} suspicious lines:")
        for fname, ln, sc in top_lines:
            print(f"   {fname}:{ln}  (Ochiai={sc:.4f})")

    top_methods = []
    method_scores = {}
    if granularity == "method":
        method_scores = build_method_scores(line_scores, all_java_files)
        top_files_set = {fname for fname, _ in sorted_files}
        flat_methods = []
        for fname, methods in method_scores.items():
            if fname in top_files_set:
                flat_methods.extend(methods)
        flat_methods.sort(key=lambda m: m["score"], reverse=True)
        top_methods = flat_methods[:top_k_methods]
        print(f"[GRANULARITY:method] Selected top-{len(top_methods)} suspicious methods:")
        for m in top_methods:
            print(f"   {m['key']} lines {m['start']}-{m['end']} (score={m['score']:.4f})")

    prompt = build_cot_prompt(
        sorted_files, source_contents, trace,
        ablation=ablation, top_lines=top_lines,
        granularity=granularity, top_methods=top_methods,
    )
    llm_result = query_llm(prompt, client, model_chain, max_retries=llm_retries)
    response = llm_result["text"]
    result = parse_llm_response(response)

    print(f"\n[LLM RAW RESPONSE]\n{response[:2000] if response else '(empty)'}\n")
    print(f"[LLM PARSED] model={llm_result['model']}, file={result['fault_file']}, "
          f"methods={result['fault_methods']}, lines={result['fault_lines']}, "
          f"confidence={result['confidence']}")

    # evaluation
    ground_truth_locations = get_d4j_ground_truth_locations(project, bug_id, bug_dir)
    ground_truth = [loc["line"] for loc in ground_truth_locations]
    ground_truth_files = list(dict.fromkeys(
        loc["file"] for loc in ground_truth_locations if loc.get("file")
    ))
    ranked_lines = result["fault_lines"]

    fault_file = result["fault_file"]
    fault_basename = os.path.basename(fault_file) if fault_file != "N/A" else "N/A"
    predicted_file_hit = fault_basename in ground_truth_files
    sbfl_file_rank = next(
        (i for i, (fname, _) in enumerate(sorted_all_files, 1) if fname in ground_truth_files),
        None,
    )
    sbfl_file_top1 = bool(sbfl_file_rank and sbfl_file_rank <= 1)
    sbfl_file_top3 = bool(sbfl_file_rank and sbfl_file_rank <= 3)
    sbfl_file_top5 = bool(sbfl_file_rank and sbfl_file_rank <= 5)
    total_lines = len(source_contents.get(fault_basename, "").splitlines()) if fault_basename != "N/A" else 1
    if total_lines == 0:
        total_lines = 1

    methods_by_file = {}
    for fname, content in source_contents.items():
        methods_by_file[fname] = extract_java_methods(content, fname)

    ground_truth_methods = []
    for loc in ground_truth_locations:
        fname = loc.get("file") or fault_basename
        if fname not in methods_by_file and fname in all_java_files:
            methods_by_file[fname] = extract_java_methods(load_java_file(all_java_files[fname]), fname)
        method = find_method_for_line(methods_by_file.get(fname, []), loc.get("line"))
        if method:
            ground_truth_methods.append(method["key"])
    ground_truth_methods = list(dict.fromkeys(ground_truth_methods))

    predicted_methods = []
    predicted_file_base = fault_basename if fault_basename != "N/A" else (sorted_files[0][0] if sorted_files else "")
    for method in result["fault_methods"]:
        if "::" in method:
            predicted_methods.append(method)
        elif predicted_file_base:
            predicted_methods.append(f"{predicted_file_base}::{method}")
    if not predicted_methods and predicted_file_base:
        if predicted_file_base not in methods_by_file and predicted_file_base in all_java_files:
            methods_by_file[predicted_file_base] = extract_java_methods(load_java_file(all_java_files[predicted_file_base]), predicted_file_base)
        for ln in ranked_lines:
            method = find_method_for_line(methods_by_file.get(predicted_file_base, []), ln)
            if method:
                predicted_methods.append(method["key"])
    predicted_methods = list(dict.fromkeys(predicted_methods))

    line_hit_top1 = compute_top_n_accuracy(ranked_lines, ground_truth, 1)
    line_hit_top3 = compute_top_n_accuracy(ranked_lines, ground_truth, 3)
    line_hit_top5 = compute_top_n_accuracy(ranked_lines, ground_truth, 5)
    method_hit_top1 = compute_top_n_accuracy(predicted_methods, ground_truth_methods, 1)
    method_hit_top3 = compute_top_n_accuracy(predicted_methods, ground_truth_methods, 3)
    method_hit_top5 = compute_top_n_accuracy(predicted_methods, ground_truth_methods, 5)

    if granularity == "method":
        hit_top1, hit_top3, hit_top5 = method_hit_top1, method_hit_top3, method_hit_top5
        total_methods = max(len(methods_by_file.get(predicted_file_base, [])), 1)
        exam = compute_exam_score(predicted_methods, ground_truth_methods, total_methods)
    else:
        hit_top1, hit_top3, hit_top5 = line_hit_top1, line_hit_top3, line_hit_top5
        exam = compute_exam_score(ranked_lines, ground_truth, total_lines)

    print(f"\n[EVALUATION] Ground truth: {ground_truth}")
    print(f"  GT file(s): {ground_truth_files or ['N/A']}")
    print(f"  Predicted file: {fault_basename} ({'HIT' if predicted_file_hit else 'MISS'})")
    print(f"  SBFL file rank: {sbfl_file_rank if sbfl_file_rank is not None else 'N/A'}")
    print(f"  Top-1: {'HIT' if hit_top1 else 'MISS'}")
    print(f"  Top-3: {'HIT' if hit_top3 else 'MISS'}")
    print(f"  Top-5: {'HIT' if hit_top5 else 'MISS'}")
    print(f"  EXAM: {exam:.4f}")

    return {
        "bug": bug_name,
        "ground_truth": ground_truth,
        "ground_truth_files": ground_truth_files,
        "ground_truth_methods": ground_truth_methods,
        "predicted_file": result["fault_file"],
        "predicted_file_hit": predicted_file_hit,
        "sbfl_file_rank": sbfl_file_rank,
        "sbfl_file_top1": sbfl_file_top1,
        "sbfl_file_top3": sbfl_file_top3,
        "sbfl_file_top5": sbfl_file_top5,
        "predicted_lines": ranked_lines,
        "predicted_methods": predicted_methods,
        "hit_top1": hit_top1,
        "hit_top3": hit_top3,
        "hit_top5": hit_top5,
        "line_hit_top1": line_hit_top1,
        "line_hit_top3": line_hit_top3,
        "line_hit_top5": line_hit_top5,
        "method_hit_top1": method_hit_top1,
        "method_hit_top3": method_hit_top3,
        "method_hit_top5": method_hit_top5,
        "exam": exam,
        # Metadata so analyze_results.py can correlate ablation/model runs
        "model": llm_result["model"],
        "requested_models": model_chain,
        "llm_attempts": llm_result["attempts"],
        "ablation": ablation,
        "granularity": granularity,
        "top_n_files": top_n,
        "top_k_lines": top_k_lines if ablation in ("lines_only", "static_only") else None,
        "top_k_methods": top_k_methods if granularity == "method" else None,
        "confidence": result.get("confidence", "N/A"),
        "reasoning": result.get("reasoning", ""),
        "prompt_chars": len(prompt) if prompt else 0,
        "response_chars": len(response) if response else 0,
        "status": "completed",
    }

class _TeeStream:
    """Write everything to both a real stream and a file. Used to capture
    all stdout/stderr while keeping the terminal visible."""
    def __init__(self, stream, file_handle):
        self._stream = stream
        self._file = file_handle
    def write(self, data):
        self._stream.write(data)
        self._file.write(data)
        self._file.flush()
    def flush(self):
        self._stream.flush()
        self._file.flush()
    def __getattr__(self, name):
        return getattr(self._stream, name)


def save_results(results, log_path, run_id, run_tag: str = ""):
    """Write results.csv and results.json next to the log file."""
    import csv, json as _json
    base = os.path.dirname(log_path) or "."
    suffix = f"_{run_tag}" if run_tag else ""
    csv_path = os.path.join(base, f"results_{run_id}{suffix}.csv")
    json_path = os.path.join(base, f"results_{run_id}{suffix}.json")

    # CSV — clean table for reports / Excel
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bug", "ground_truth", "ground_truth_files",
                    "predicted_file", "predicted_file_hit",
                    "sbfl_file_rank", "sbfl_file_top1", "sbfl_file_top3", "sbfl_file_top5",
                    "predicted_lines",
                    "hit_top1", "hit_top3", "hit_top5", "exam",
                    "model", "ablation", "granularity", "top_n_files", "top_k_lines",
                    "top_k_methods", "ground_truth_methods", "predicted_methods",
                    "line_hit_top1", "line_hit_top3", "line_hit_top5",
                    "method_hit_top1", "method_hit_top3", "method_hit_top5",
                    "prompt_chars", "response_chars",
                    "status", "confidence", "error"])
        for r in results:
            w.writerow([
                r.get("bug", ""),
                ";".join(r.get("ground_truth", []) or []),
                ";".join(r.get("ground_truth_files", []) or []),
                r.get("predicted_file", ""),
                r.get("predicted_file_hit", False),
                r.get("sbfl_file_rank", ""),
                r.get("sbfl_file_top1", False),
                r.get("sbfl_file_top3", False),
                r.get("sbfl_file_top5", False),
                ";".join(r.get("predicted_lines", []) or []),
                r.get("hit_top1", False),
                r.get("hit_top3", False),
                r.get("hit_top5", False),
                f"{r.get('exam', 1.0):.4f}",
                r.get("model", ""),
                r.get("ablation", ""),
                r.get("granularity", ""),
                r.get("top_n_files", ""),
                r.get("top_k_lines", "") if r.get("top_k_lines") is not None else "",
                r.get("top_k_methods", "") if r.get("top_k_methods") is not None else "",
                ";".join(r.get("ground_truth_methods", []) or []),
                ";".join(r.get("predicted_methods", []) or []),
                r.get("line_hit_top1", False),
                r.get("line_hit_top3", False),
                r.get("line_hit_top5", False),
                r.get("method_hit_top1", False),
                r.get("method_hit_top3", False),
                r.get("method_hit_top5", False),
                r.get("prompt_chars", ""),
                r.get("response_chars", ""),
                r.get("status", "completed" if not r.get("error") else "failed"),
                r.get("confidence", ""),
                r.get("error", ""),
            ])
    # JSON — full detail including LLM reasoning
    with open(json_path, "w", encoding="utf-8") as f:
        _json.dump(results, f, indent=2, default=str)

    print(f"\n[OUTPUT] CSV  -> {csv_path}")
    print(f"[OUTPUT] JSON -> {json_path}")
    print(f"[OUTPUT] LOG  -> {log_path}")


def aggregate_metrics(results):
    """Compute aggregate Top-N accuracy and mean EXAM over all runs."""
    results = [r for r in results if r.get("status", "completed") == "completed" and not r.get("error")]
    n = len(results)
    if n == 0:
        return {}
    top1 = sum(1 for r in results if r.get("hit_top1")) / n
    top3 = sum(1 for r in results if r.get("hit_top3")) / n
    top5 = sum(1 for r in results if r.get("hit_top5")) / n
    mean_exam = sum(float(r.get("exam", 1.0)) for r in results) / n
    return {"n": n, "top1": top1, "top3": top3, "top5": top5, "mean_exam": mean_exam}


def main():
    args = parse_args()
    model_chain = build_model_chain(args)
    API_KEY = os.environ.get("GEMINI_API_KEY")
    if not API_KEY:
        raise ValueError("Set GEMINI_API_KEY environment variable.")
    client = genai.Client(api_key=API_KEY)

    # Set up logging: capture all stdout+stderr to a timestamped file
    run_id = time.strftime("%Y%m%d_%H%M%S")
    log_dir = os.path.expanduser("~/apr_logs")
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, f"run_{run_id}.log")
    log_file = open(log_path, "w", encoding="utf-8", buffering=1)

    # Header so the log has context
    bug_list = " ".join(args.bug_ids)
    log_file.write(f"=== APR-v2 run started at {run_id} ===\n")
    log_file.write(f"Project:  {args.project}\n")
    log_file.write(f"Bug IDs:  {bug_list}\n")
    log_file.write(f"Models:   {' -> '.join(model_chain)}\n")
    log_file.write(f"Top-N:    {args.top_n_files}\n")
    log_file.write(f"Ablation: {args.ablation}\n")
    log_file.write(f"Gran.:    {args.granularity}\n")
    log_file.write(f"Top-K:    {args.top_k_lines}\n")
    log_file.write(f"Top-M:    {args.top_k_methods}\n")
    log_file.write(f"Run tag:  {args.run_tag}\n\n")
    log_file.flush()

    old_stdout, old_stderr = sys.stdout, sys.stderr
    sys.stdout = _TeeStream(old_stdout, log_file)
    sys.stderr = _TeeStream(old_stderr, log_file)

    try:
        results = []
        for bug_id in args.bug_ids:
            try:
                res = run_pipeline(
                    args.project, bug_id, args.base_dir, args.top_n_files,
                    model_chain, args.flacoco_jar, client, args.llm_retries,
                    ablation=args.ablation, top_k_lines=args.top_k_lines,
                    granularity=args.granularity, top_k_methods=args.top_k_methods,
                )
                if res:
                    results.append(res)
                else:
                    # Pipeline returned None (infrastructure failure).
                    # Still log something for the report.
                    results.append({
                        "bug": f"{args.project}-{bug_id}",
                        "ground_truth": [],
                        "predicted_file": "N/A",
                        "predicted_lines": [],
                        "hit_top1": False,
                        "hit_top3": False,
                        "hit_top5": False,
                        "exam": 1.0,
                        "model": "",
                        "requested_models": model_chain,
                        "ablation": args.ablation,
                        "granularity": args.granularity,
                        "status": "failed",
                        "error": "pipeline failed",
                    })
            except LLMUnavailableError as e:
                print(f"[LLM UNAVAILABLE] {args.project}-{bug_id}: {e}")
                results.append({
                    "bug": f"{args.project}-{bug_id}",
                    "ground_truth": [],
                    "predicted_file": "N/A",
                    "predicted_lines": [],
                    "predicted_methods": [],
                    "hit_top1": False,
                    "hit_top3": False,
                    "hit_top5": False,
                    "exam": 1.0,
                    "model": "",
                    "requested_models": model_chain,
                    "llm_attempts": e.attempts,
                    "ablation": args.ablation,
                    "granularity": args.granularity,
                    "status": "skipped_llm_unavailable",
                    "error": str(e),
                })
                print("[ABORT] No configured model is currently usable. Stopping this run without scoring more bugs.")
                break
            except Exception as e:
                print(f"[PIPELINE ERROR] {args.project}-{bug_id}: {e}")
                results.append({
                    "bug": f"{args.project}-{bug_id}",
                    "error": str(e),
                    "hit_top1": False, "hit_top3": False, "hit_top5": False,
                    "exam": 1.0,
                    "model": "",
                    "requested_models": model_chain,
                    "ablation": args.ablation,
                    "granularity": args.granularity,
                    "status": "failed",
                })

        print("\n" + "=" * 60)
        print("FINAL BENCHMARK REPORT (FLACOCO SBFL + Dynamic Trace)")
        print("=" * 60)
        print(f"{'Bug':<15} {'Status':<24} {'Top-1':<8} {'Top-3':<8} {'Top-5':<8} {'EXAM':<8}")
        for r in results:
            print(f"{r.get('bug', '?'):<15} "
                  f"{r.get('status', 'completed'):<24} "
                  f"{r.get('hit_top1', False)!s:<8} "
                  f"{r.get('hit_top3', False)!s:<8} "
                  f"{r.get('hit_top5', False)!s:<8} "
                  f"{float(r.get('exam', 1.0)):.4f}")

        agg = aggregate_metrics(results)
        if agg:
            print("\n[AGGREGATE]")
            print(f"  Bugs run:      {agg['n']}")
            print(f"  Top-1 acc:     {agg['top1']:.2%}")
            print(f"  Top-3 acc:     {agg['top3']:.2%}")
            print(f"  Top-5 acc:     {agg['top5']:.2%}")
            print(f"  Mean EXAM:     {agg['mean_exam']:.4f}")

        save_results(results, log_path, run_id, run_tag=args.run_tag)

    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        log_file.close()

if __name__ == "__main__":
    main()
