# M6 demo: local LLM explanations

A stand-alone prototype of the M6 step. It gives one flagged incident to a locally running
Foundation-Sec-8B-Instruct and gets back a Turkish or English explanation in the SRS 3.1.3 fields.
**It is not connected to `main.py`, the database or the M1/M2 pipeline.**

## Run it

Needs [Ollama](https://ollama.com), about 5 GB of disk for the model and, for usable speed, a GPU with 8 GB of memory.

```powershell
ollama pull hf.co/mradermacher/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M
ollama cp hf.co/mradermacher/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M foundation-sec
cd backend
python -m llm.m6_demo ml_ssh_bruteforce en
python -m llm.m6_demo nlp_webshell tr
python -m pytest tests/test_m6_demo.py
```

The tests use a fake model, so they run without Ollama. The GGUF file is a community conversion;
Cisco publishes only a Q8 GGUF for this version.

## What it does

1. Puts the alerts, SHAP values or text-classifier result between `<untrusted_data>` tags (SR-1).
2. Adds a short, hand-picked list of ATT&CK entries. There is no vector search yet.
3. Asks for JSON that follows a fixed schema, at temperature 0.
4. Checks that every cited evidence ref and technique id exists, that no alert is left out, and that
   `why_flagged` names the two strongest features (or the text probability).
5. On failure, tells the model what was wrong and retries at most twice, then stores `unverified` or `failed`.

## Files

| Path | Content |
| --- | --- |
| `examples/ml_ssh_bruteforce.json` | Score above θ, explained with SHAP values |
| `examples/nlp_webshell.json` | Score below θ, caught by the text classifier |
| `outputs/*.json` | Unedited answers of the real model, 17 Dec 2026 |

**The examples are written by hand.** Scores, SHAP values and the text probability do not come from a
trained model. Feature names follow M1 v2.0. Only the files in `outputs/` are real model output.

## First observations

Two incidents, four runs on an RTX 4060 Laptop (8 GB). These are observations, not results.

- 18-42 s per explanation, including one retry.
- In English the model left the successful login out of the evidence. The check caught it and the retry fixed it.
- **`verified` does not mean true.** Both Turkish summaries confuse the source and the target of the traffic
  (for example "Web-srv-02'den" for a request sent *to* web-srv-02) and still pass the check.
- The same incident got severity `medium` in English and `high` in Turkish, which supports sorting by `rule_severity` only.
- A retry at temperature 0 with an unchanged prompt is likely to repeat the error, so the retry prompt lists the problems.

## Open points

- `evidence[]` holds `{ref, statement}` objects here. `ExplanationOut` in `main.py` uses plain strings.
- Feature directions are not checked yet (rest of FR-2.5.5).
- Not done: ATT&CK retrieval, separate worker with `role_llm_writer`, queue, injection tests.
- License: the NOTICE file of the model names the Llama 3.1 Community License for the base model and Apache 2.0 for Cisco's changes. SRS and SDD mention only Apache 2.0.
