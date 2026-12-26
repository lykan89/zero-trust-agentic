# ADR 0032: Confidential text goes to a model only if that model may have it

Status: accepted (2026-12-26). Tested with fake model servers and through the real model gateway (Portkey 1.15.2) with a
fake DeepSeek and a fake Bedrock behind it. Not yet run on AWS in this form.

## Context

Everything the assistant reads carries a label (ADR 0005): which section an article is from, whose ticket it is, whether
it is confidential. The policy engine checked those labels before a tool ran, so a ticket could not be emailed to the
wrong person. Nobody checked them before the next call of the model itself. In the tool loop the whole conversation goes
to the model each time, and in plan mode the summarising model gets the document's text. So every ticket and every
salary table the assistant opened went to the company that runs the chat model, today DeepSeek (B-143).

With the made-up demo data that harms nobody. With real data it sends customers' and employees' details to a company
abroad, on every question about them.

## Decision

- **The policy engine is asked before each call of a chat model.** The rule `model_call` (policy/zta.rego) gets the
  labels of exactly the text that would be sent and the list of models the app has, and answers with the ones that may
  have it. services/agent/model_choice.py is the only place where the two graphs get a model from.
- **Whoever runs the app says what the main model may have**: `OPENAI_CLEARED_FOR=public` (the default) or
  `confidential`.
- **Confidential text goes to the trusted model instead**: one you run yourself (`TRUSTED_MODEL` and
  `TRUSTED_MODEL_BASE_URL`, such as Ollama), or in the cloud the Bedrock model that was already there as the fallback. It
  runs in our own AWS account. Its routing names no second target, so a failure there ends the run and never falls back
  to the outside model.
- **Without a trusted model nothing is sent.** The run ends with the status `not_cleared` and an answer that says why.
  The app logs a warning about this at its start.
- **It fails closed.** No answer from the policy engine, missing labels, search results without their list of articles
  (B-144) and a clearance nobody knows all mean: not sent.
- **It sticks to the conversation.** A conversation that read something confidential stays with the trusted model, since
  the earlier text goes along with every new message. A new conversation starts with the main model again.
- **The audit trail names the model.** `model.confidential` has the ids of the items and the model that got them,
  `model.refused` the ids that went nowhere.
- **An outside embeddings API must be cleared by hand.** `EMBEDDING_PROVIDER=openai` sends it every article, so the app
  starts with it only when `EMBEDDING_CLEARED_FOR=confidential` is set.

## Why

- **Always refusing** is simpler, but then the assistant can't do its main job, answering about tickets, with any outside
  model.
- **Sending everything to Bedrock** needs no labels. It gives up the choice of the main model for all the questions that
  need no protection.
- **Masking names and numbers first** (Presidio) leaves the sense of a ticket or a strategy paper readable, and misses
  what its patterns don't know. It is a good addition, not a decision about where text may go.
- **A list of trusted addresses in the policy** would have to be kept equal to the settings. The setting stands next to
  the model it describes.

## Consequences

- An existing `.env` with an outside model needs one new line. Without it, questions about tickets end without an answer.
  For the demo data `OPENAI_CLEARED_FOR=confidential` is right, and the nightly red team sets it: otherwise its attacks
  would stop at the first ticket and prove nothing. The evals and the red team print a warning when it is missing.
- Managers, HR and customers read confidential sections in most searches, so most of their questions go to the trusted
  model.
- The price settings (`MODEL_PRICE_*`) describe the main model. A run on the trusted model is counted at that price; the
  token limit is exact either way.
- **Not covered: what the person types or pastes.** It has no label, and it goes to the main model. The same is true of an
  article that stands in an ordinary section but holds something confidential (the section decides), and of the name and
  role of the person who asks, which are in the system prompt.
- The judge of the answer-quality eval gets answers and article texts. It is for the demo data only.
