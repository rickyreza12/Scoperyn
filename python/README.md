# Python integration

The client uses only the Python standard library. The gateway is the authority for every execution. The caller must treat a denial or transport error as failure. Never run a rejected operation directly or retry with a privileged token.

```python
import os
from scoperyn_client import Client

agent = Client("http://127.0.0.1:8787", os.environ["SCOPERYN_AGENT_TOKEN"])
decision = agent.execute("customer.read", "customer-001", {})
print(decision["status"])
```

Tool and resource names must match your local gateway policy. For an explicitly reviewed request, a human operator can use a separate Client with their own bearer token and call approve(subject_id, tool, resource, arguments, ttl_seconds=60). Pass the returned receipt ID to the agent's execute call for the identical request. Do not expose human credentials to the model. Use HTTPS outside loopback.

Run tests from the repository root:

```sh
python -m unittest discover -s python -v
```

Optional local LangGraph demonstration: install langgraph separately, start a local gateway and set SCOPERYN_AGENT_TOKEN, then run python/langgraph_demo.py with --tool and --resource matching a synthetic local policy. The graph sends a fixed proposal and records the gateway decision; it never grants permission itself.
