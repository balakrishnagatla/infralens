# Use cases

## 1. The 2 AM incident: "what changed?"
**Before:** an alarm fires, and the on-call engineer opens the console, CloudWatch, CloudTrail and the CI history,
then pastes errors into a chatbot that can't see any of it. That takes 30–45 minutes to a first hypothesis.
**With infralens:** *"Why is payment-api failing?"* The AI calls `find_incidents`, which already carries the
error spike, sample log lines (secrets masked) and the deploy that happened 6 minutes earlier, then
`search_logs` to confirm. First hypothesis in under 2 minutes, with evidence.

## 2. The Monday-morning discoveries report
Watch mode runs before anyone wakes up and opens one GitHub Issue: *"3 new, 2 fixed since yesterday; $533/mo
of cost savings available; payment-api error spike after deploy :149."* Because findings are deduplicated and tracked, the
report shows only what changed, so people keep reading it.

## 3. FinOps without a FinOps team
*"Where can we save money? Group it by team."* `find_cost_savings` returns totals by team from tags, each with
a ready-to-run action. Resources without an owner show up as ownership gaps, so they get claimed.

## 4. Early warning before it's an incident
Capacity trends ("orders-db runs out of storage in ~5 days") and error-rate drift appear in the daily
report *before* the alarm threshold is crossed. That's the shift from reactive to proactive.

## 5. One standard, any model, any cloud
Security wants Claude, the data team uses ChatGPT, and the air-gapped environment runs Llama on Ollama.
They all use the same MCP server, the same read-only IAM role and the same audit log. Adding Azure or GCP
means adding a plugin, not a new tool.

## 6. Proving the platform's value
`savings_report` turns the work into a number leadership understands: monthly and annual cost savings captured
from cost savings opportunities that were actually resolved, plus reliability alerts raised early.
