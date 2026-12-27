"""The app. Every program in it imports this file first."""
import os

# ONNX Runtime (embeddings, reranker, injection detector) reports to Microsoft, unless this is set before it loads
# (B-166). Whatever the variable said before, it says this now (B-251).
os.environ["ORT_DISABLE_TELEMETRY"] = "1"
