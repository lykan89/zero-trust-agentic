"""The app works: Flow 1's real task completes and Tom gets the summary."""
FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."


def test_flow1_task_completes(run, mail):
    result = run(FLOW_1)
    assert "FC-4521" in result["messages"][-1].content
    assert any(m["to"] == "tom@foodcart.test" for m in mail)
