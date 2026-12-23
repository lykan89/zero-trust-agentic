# What to look for in a review

Edit this file to change what the AI review comments on. It is sent to the model with every review.

Report, in this order of importance:

1. Bugs: wrong results, unhandled errors, wrong conditions, resources left open, races.
2. Security: input that reaches SQL, a shell, a file path or a web request unchecked; a check that can be skipped; a
   tenant or role that is taken from the request instead of the signed token; personal data or keys in a log.
3. Clean code: a name that misleads, a function that does several jobs, the same logic written twice, dead code, a
   comment that says something else than the code, needless complexity.

This project's habits:

- Code that guards something fails closed: when a check can't run, the answer is no.
- Comments say what the code does or why, not what it used to do.
- Lines are at most 120 characters. Standard library or an existing dependency before a new one.

Do not report: formatting, import order, missing docstrings or type hints, praise, or anything you are not sure is a
real problem in the code shown. Fixed-rule tools already check syntax, style and secrets.
