"""The pull request review bot (.github/workflows/pr-review.yml, docs/adr/0028 and 0047). It comments; it never changes
code.

key_place.py says whether only the code on main can read the model's key
prepare.py   collects the changed code, without lines that look like a secret
ai.py        asks a model to review it; no tools, no GitHub access
post.py      checks every finding against the diff and writes the comments

Standard library only: the jobs that hold a key or may write to GitHub install nothing.
"""
