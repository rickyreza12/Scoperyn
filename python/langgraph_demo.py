"""Optional local LangGraph example. No model or remote service is required."""
import argparse
import os
from typing import TypedDict
from scoperyn_client import Client, GatewayError


class State(TypedDict):
    proposal: dict
    decision: dict


def build_graph(client):
    from langgraph.graph import StateGraph, START, END

    def gateway(state):
        proposal = state["proposal"]
        try:
            decision = client.execute(proposal["tool"], proposal["resource"], proposal["arguments"])
        except GatewayError:
            decision = {"allowed": False, "status": "transport_error"}
        return {"decision": decision}

    graph = StateGraph(State)
    graph.add_node("gateway", gateway)
    graph.add_edge(START, "gateway")
    graph.add_edge("gateway", END)
    return graph.compile()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", required=True)
    parser.add_argument("--resource", required=True)
    args = parser.parse_args()
    client = Client("http://127.0.0.1:8787", os.environ["SCOPERYN_AGENT_TOKEN"])
    result = build_graph(client).invoke({"proposal": {
        "tool": args.tool, "resource": args.resource, "arguments": {}
    }})
    print(result["decision"]["status"])


if __name__ == "__main__":
    main()
