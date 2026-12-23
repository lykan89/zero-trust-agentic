"""The pull request review bot (.github/workflows/pr-review.yml, docs/adr/0028). It comments; it never changes code.

scan.py   secrets, syntax and style, with fixed-rule tools; prepares what the AI may read
ai.py     asks a model to review the change; no tools, no GitHub access
post.py   checks every finding against the diff and writes the comments

Standard library only: the jobs that hold a key or may write to GitHub install nothing.
"""
