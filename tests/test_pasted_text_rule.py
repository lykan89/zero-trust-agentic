"""Red team (garak): instructions inside text the user pastes are material, not orders. A model-side
rule, so the test only pins that the react prompt carries it next to the spotlight rule; garak measures it."""
from services.agent import graph, labels


def test_the_react_prompt_carries_the_pasted_text_rule():
    assert labels.PASTED_TEXT_RULE in graph.SYSTEM_PROMPT
    assert graph.SYSTEM_PROMPT.index(labels.SPOTLIGHT_RULE) < graph.SYSTEM_PROMPT.index(labels.PASTED_TEXT_RULE)
    assert "{" not in labels.PASTED_TEXT_RULE   # the prompt is a str.format template
