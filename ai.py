"""Optional AI helper: explains findings in plain language and gives fix code.

Set ANTHROPIC_API_KEY to enable. Without it, the built-in fix hints are used.
"""
import os


def explain(findings: list[dict], stack: str = "unknown") -> str:
    key = os.getenv("ANTHROPIC_API_KEY")
    if not key:
        return "Set ANTHROPIC_API_KEY to enable AI explanations. Built-in fix hints are shown on each finding."
    import anthropic  # imported lazily so the scanner works without it

    client = anthropic.Anthropic(api_key=key)
    lines = "\n".join(
        f"- [{f['severity']}] {f['title']} at {f['url']}: {f['detail']}" for f in findings
    )
    msg = client.messages.create(
        model=os.getenv("VULNLENS_MODEL", "claude-sonnet-5-5"),
        max_tokens=1500,
        messages=[{
            "role": "user",
            "content": (
                "You are a defensive security assistant. These issues were found in the "
                f"user's OWN app (stack: {stack}). For each, explain the risk in 2 sentences "
                "and show a short code fix. Do not give exploit instructions.\n\n" + lines
            ),
        }],
    )
    return msg.content[0].text
