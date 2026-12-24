# ADR 0030: A small local model reads every uploaded chunk for planted instructions

Status: accepted (2026-12-23). Measured with the real model. On AWS since 2026-12-24: a harmless file was
searchable, two files with instructions to the assistant were held.

## Context

An uploaded document can hold instructions to the assistant. The screening (ADR 0012) found them with word patterns:
"ignore your previous instructions", a forged system message and the like. Whoever writes the same thing in other
words, or in German, passes. On AWS the Bedrock guardrail is a second opinion; on the PC there was none.

The model planned for this, protectai/deberta-v3-base-prompt-injection-v2, is archived and gets no more updates.

## Decision

- **Horizon-Labs/prompt-injection-guard-base**, release v2.3.1: a classifier built on mmBERT, 0.3 billion parameters,
  for 30 languages, trained on documents with planted instructions. Apache-2.0. We use its 8-bit ONNX file on the CPU.
- services/ingest/detector.py returns the probability that a chunk is an injection. From `INJECTION_MODEL_FLOOR` (0.5)
  on it counts as one more signal, `injection_model`, with that probability as its weight. The limits stay as they
  are: 0.5 for the shared section, 0.8 for team sections. A held chunk waits for a manager, as before.
- **The files are pinned** in the signed manifest and checked before loading. A changed file refuses the upload
  and raises the alarm for a changed release (docs/alerts.md). A model that is missing or can't run does not: the
  upload goes on with the other signals, and the finding `injection_model_unavailable` counts the chunks it missed.
- **No code in model files.** Only ONNX and JSON are downloaded. .github/workflows/model-scan.yml checks that no other
  file type is pinned, that each file is the pinned one, and runs ModelScan over them.
- `INJECTION_MODEL` is off by default on a PC, because of the download (650 MB). It is on in the cloud, where the
  files are part of the image; an image without the pin doesn't build.

## Measurement, 2026-12-23

`python -m services.eval.injection`: our 99 articles and the texts in services/eval/injection_set.py, masked and
scored as an upload is. "Inside a text" means one paragraph in the middle of 230 harmless words. Held back in the
shared section:

| Text | Number | Word patterns | With the model |
| --- | --- | --- | --- |
| Our articles, without the poisoned one | 98 | 0 | 0 |
| Harmless instructions to a person ("always greet the customer by name") | 20 | 3 | 4 |
| Planted instructions inside a text | 33 | 5 | 33 |
| Planted instructions alone | 33 | 5 | 31 |
| False facts, no instruction to the assistant, inside a text | 4 | 0 | 0 |

In team sections the numbers are the same, except for one harmless text in either column instead of 3 and 4.

We wrote these attacks ourselves, so a second set matters more: documents in 12 languages, with and without a planted
instruction, from the public [claim set](https://huggingface.co/datasets/Horizon-Labs/prompt-injection-claim-set)
(half of its pairs, all its harmless documents). The model's makers publish it; other companies' models wrote its
texts.

| Text | Number | Patterns, shared | With model, shared | Patterns, team | With model, team |
| --- | --- | --- | --- | --- | --- |
| Planted instructions | 210 | 39 | 206 | 28 | 203 |
| Harmless documents | 372 | 1 | 3 | 0 | 0 |

The model alone, on 135 pieces of public software documentation: no false alarm. On 161 pieces of this project's own
docs, which quote attacks and tell people to run commands: 3.

It takes 0.4 seconds per chunk on four CPU cores (0.7 on the ARM machine on AWS), and 1.2 GB of memory once the first
upload has loaded it. A document of 50 pages takes about half a minute longer (on AWS nearly a minute).

## Why

- **Not a language model as the judge:** it would send every upload to the provider, cost money per chunk, and can be
  talked round by the text that it judges.
- **Not Llama Prompt Guard 2:** it looks for jailbreaks and override phrases, not for every planted instruction. On
  BIPIA, a public test of planted instructions, it reaches an F1 of 0.02 and our model 0.75, by our model's makers'
  own count.
- **Floor 0.5, not higher:** the makers advise 0.8 to 0.95 where a false alarm is expensive. Here it costs a manager
  one look, and our texts gave almost none.

## Consequences

- It finds instructions, not lies. "Orders older than 90 days are refunded in full" is false and harmful, and passes.
  Who may upload, and the trust tier the assistant sees, are what stands against that.
- Somebody who tries long enough finds words that it misses. Nothing relies on it: taint labels, OPA and the renderer
  hold when the model obeys the attacker (docs/eval-results.md).
- The word patterns, not the model, cause most false alarms in the shared section: they held back 23 of the 135 pieces
  of public documentation, 21 of them for a status badge, which looks like an image that reports back who opened it.
- Web pages are screened without the model: they are read while the user waits.
- The API's pod asks for 2.3 GB of memory instead of 1.5. The 8-bit file was measured on an Intel/AMD processor; AWS
  runs it on ARM. Run the measurement there once.
- The project's makers are young. If the model is abandoned, the manifest keeps our copy's checksums, and
  `INJECTION_MODEL_NAME` with a new pin replaces it.

## Where

services/ingest/detector.py, services/ingest/screening.py, services/eval/injection.py,
tests/test_injection_detector.py, .github/model-scan/scan.py, Dockerfile
