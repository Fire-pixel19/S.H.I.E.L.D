"""One-shot gateway client. No provider key, server credentials or direct MCP transport."""

import getpass
import json
import sys

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_token: SecretStr
    agent_token: SecretStr
    message: str = Field(min_length=1, max_length=32768)


def main() -> int:
    try:
        if sys.stdin.isatty():
            request = Request(
                user_token=SecretStr(getpass.getpass("User JWT: ")),
                agent_token=SecretStr(getpass.getpass("Agent token: ")),
                message=input("Request: "),
            )
        else:
            request = Request.model_validate_json(sys.stdin.readline(65536))
        response = httpx.post(
            "http://api:8000/chat",
            trust_env=False,
            timeout=60,
            headers={
                "Authorization": "Bearer " + request.user_token.get_secret_value(),
                "X-Agent-Token": request.agent_token.get_secret_value(),
            },
            json={"message": request.message},
        )
        response.raise_for_status()
        data = response.json()
        print(
            json.dumps(
                {
                    key: data[key]
                    for key in (
                        "session_id",
                        "disposition",
                        "delivered_text",
                        "tool_call_count",
                        "trace_count",
                    )
                }
            )
        )
    except (ValueError, KeyError, httpx.HTTPError, EOFError):
        print("Gateway request failed. Check credentials and service health.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
