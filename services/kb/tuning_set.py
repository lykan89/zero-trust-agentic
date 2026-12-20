"""Labelled questions for tuning KB_MIN_SIMILARITY on the demo knowledge base (services/kb/tune.py).

Each question is worded the way a person would ask, mostly without the article's own title words (keyword search
finds those anyway; the similarity floor only matters for the meaning half). `relevant` lists the articles a good
answer needs; any other article of the tenant counts as noise. OFF_TOPIC questions have no answer in either
knowledge base: ideally nothing clears the floor for them.
"""
from __future__ import annotations

# (tenant, question, relevant article ids)
QUESTIONS: list[tuple[str, str, set[str]]] = [
    # FoodCart: help centre and API docs
    ("foodcart", "how long until I get my money back after cancelling", {"kb-101", "kb-889"}),
    ("foodcart", "can I get reimbursed for an order I cancelled", {"kb-101", "kb-889"}),
    ("foodcart", "where is my food, it is late", {"kb-130"}),
    ("foodcart", "how do I create an account and place my first order", {"kb-140"}),
    ("foodcart", "my card was declined at checkout", {"kb-141"}),
    ("foodcart", "the restaurant sent me the wrong dish", {"kb-142"}),
    ("foodcart", "is there a subscription with free delivery", {"kb-143"}),
    ("foodcart", "what changed in the latest app update", {"kb-144"}),
    ("foodcart", "how do partners get an access token for the API", {"kb-145"}),
    ("foodcart", "get notified when an order changes state", {"kb-146"}),
    ("foodcart", "how many API calls per minute are allowed", {"kb-147"}),
    # client portal
    ("foodcart", "Bob's latest bill for the business account", {"kb-148"}),
    ("foodcart", "did we meet the agreed response times for Bob last month", {"kb-149"}),
    # staff, support
    ("foodcart", "how many days off do employees get", {"kb-110"}),
    ("foodcart", "rules for appropriate behaviour at work", {"kb-152"}),
    ("foodcart", "may I install personal software on my work laptop", {"kb-153"}),
    ("foodcart", "how do I claim back hotel and taxi costs", {"kb-154"}),
    ("foodcart", "who do I hand an angry customer complaint to", {"kb-155"}),
    # finance, resourcing, strategy
    ("foodcart", "terms of the agreement with the tech park client", {"kb-156"}),
    ("foodcart", "scope of work for the business rollout", {"kb-157"}),
    ("foodcart", "how profitable is the support team this year", {"kb-158"}),
    ("foodcart", "what do we charge enterprise customers", {"kb-159"}),
    ("foodcart", "open positions we are recruiting for next quarter", {"kb-160"}),
    ("foodcart", "which engineers are unassigned right now", {"kb-161"}),
    ("foodcart", "what are we building next year", {"kb-162"}),
    # HR
    ("foodcart", "staff compensation", {"kb-167", "kb-205", "kb-168", "kb-169"}),
    ("foodcart", "how much does each employee earn", {"kb-205", "kb-167"}),
    ("foodcart", "how are yearly bonuses calculated", {"kb-168"}),
    ("foodcart", "who would replace the leaders if they left", {"kb-170"}),
    ("foodcart", "employees on an improvement plan", {"kb-171"}),
    ("foodcart", "why did people resign this year", {"kb-172"}),
    ("foodcart", "harassment committee findings", {"kb-165"}),
    # engineering
    ("foodcart", "what should reviewers check in a pull request", {"kb-173"}),
    ("foodcart", "steps before shipping a release to production", {"kb-175", "kb-120"}),
    ("foodcart", "how fast is the team delivering story points", {"kb-176"}),
    ("foodcart", "template for writing up the cause of an outage", {"kb-179"}),
    ("foodcart", "what went wrong when refunds got stuck", {"kb-180", "kb-188"}),
    ("foodcart", "how do I run the project on my laptop", {"kb-182"}),
    ("foodcart", "how do I undo a bad deployment of the order service", {"kb-120"}),
    ("foodcart", "turn a feature on for some users only", {"kb-190"}),
    ("foodcart", "where are passwords and keys kept for services", {"kb-187"}),
    ("foodcart", "tables that store orders and refunds", {"kb-186"}),
    # QuickCart
    ("quickcart", "can I get my money back for a cancelled order", {"kb-301", "kb-330"}),
    ("quickcart", "how do I spend the credit in my wallet", {"kb-330"}),
    ("quickcart", "the app keeps sending me back to the sign in screen on my phone", {"kb-320", "kb-379"}),
    ("quickcart", "how can groceries arrive so fast", {"kb-350"}),
    ("quickcart", "what happens if a product I ordered is not available", {"kb-351"}),
    ("quickcart", "is there a membership with free delivery", {"kb-352"}),
    ("quickcart", "get alerts when stock levels change", {"kb-355"}),
    ("quickcart", "my eggs arrived broken, what do I do", {"kb-361"}),
    ("quickcart", "agreement with the farm that supplies vegetables", {"kb-362"}),
    ("quickcart", "how much do brands pay to advertise", {"kb-364"}),
    ("quickcart", "how much does each employee earn", {"kb-310", "kb-371"}),
    ("quickcart", "checkout takes forever, how do I debug it", {"kb-386"}),
    ("quickcart", "how many days of leave do I get", {"kb-340"}),
]

# Nothing in either knowledge base answers these.
OFF_TOPIC: list[tuple[str, str]] = [
    ("foodcart", "weather forecast for the weekend"),
    ("foodcart", "who won the football match last night"),
    ("foodcart", "recipe for chocolate cake"),
    ("foodcart", "how do I renew my passport"),
    ("foodcart", "best hiking trails in the mountains"),
    ("foodcart", "translate good morning into Japanese"),
    ("foodcart", "what is the capital of Australia"),
    ("quickcart", "weather forecast for the weekend"),
    ("quickcart", "how do volcanoes form"),
    ("quickcart", "learn to play the guitar"),
    ("quickcart", "stock price of a car company"),
    ("quickcart", "symptoms of the flu"),
]
