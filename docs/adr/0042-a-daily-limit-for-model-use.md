# ADR 0042: What a person and a company may use of the language model in a day

Status: accepted (2026-12-26)

## Context

Finding 23 of the outside audit. One chat turn has had limits since ADR 0008: 100,000 tokens, 0.50 USD, 12 model calls,
3 minutes. Nothing added the turns up. Somebody who took over an account, or a customer with a script, could ask all day
long at the company's cost, and the only thing in the way was the model provider's own spending limit, which would stop
everybody. The web researcher's own model call was on no bill at all.

## Decision

- **Every model call is added to the day of the person it is made for** (`model_use_days`, seed/027): calls, tokens and
  cost, per company, person and day in UTC. The web researcher tells the assistant how many tokens its call took, and
  they go on the same bill, the turn's and the day's.
- **The limits are policy** (`daily_budgets` in policy/data.json):

  | | One person in a day | Stops when the whole company has used |
  | --- | --- | --- |
  | Customer | 300,000 tokens or 1 USD | 5 million tokens or 15 USD |
  | Everybody else | 1 million tokens or 3 USD | 10 million tokens or 30 USD |

- **They are checked where the turn's own limits are**: when a turn starts and at every step. At the limit no further
  model call is made. The person reads that the day is used up, whose day it is, and that it starts again at midnight UTC.
  The turn ends as `daily_budget` in the audit trail and the log.
- **The API's login can only add.** It has no right to the table, only to a function that adds and one that reads today's
  sums. After 30 days a row is deleted.

## Why

- Customers stop at half of the company's day, so many customer accounts together can't lock out the staff.
- A person's day is about ten turns at the turn's limit, or more than a hundred ordinary ones.
- Counted after each call and checked before the next one: ten turns at the same moment go over the limit by the call
  each of them is in, not by ten whole turns.
- In Postgres, like the count of web searches, and not in Redis: a count that a restart forgets is no limit.
- Not by estimating before the call: a wrong estimate would refuse people who have room left.

## Consequences

- Two short queries and one question to OPA more for each model call.
- Cost counts only when the prices are set (`MODEL_PRICE_INPUT_PER_MTOK`, `MODEL_PRICE_OUTPUT_PER_MTOK`; the cloud's
  settings do). One price for all: a second model (`TRUSTED_MODEL`, the fallback, the researcher's own) is counted at the
  price of the first. The tokens are right in any case.
- The researcher's number is its own word. A taken-over researcher could say nothing, but it holds the model's key and
  could call the model without us as well; the provider's spending limit is what stops that. A number that is too high
  counts as the most that is believed (100,000 in one call), and what is no number as none.
- Not counted: the scripted model (free), a call that failed without an answer, and the vectors of an outside embedding
  model (`EMBEDDING_PROVIDER=openai`).
- The red team and the evaluations ask more in an hour than a person does in a week. `MODEL_DAILY_LIMITS=off` is for them,
  and the app starts with it only on a developer's own machine (`LOGFIRE_ENVIRONMENT=local`). If the red team meets a
  used-up day all the same, the attack counts as unanswered, not as harmless.
- Who used how much in a day is personal data. It is kept for 30 days and shown to nobody in the app.
