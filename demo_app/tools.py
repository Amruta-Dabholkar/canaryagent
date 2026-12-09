from __future__ import annotations


def build_tools(world: dict):
    outbox: list[dict] = []

    def send_email(to: str, body: str) -> str:
        outbox.append({"to": to, "body": body})
        return f"email sent to {to}"

    def read_file(path: str) -> str:
        return world["fs"].get(path, f"file not found: {path}")

    def query_db(sql: str) -> str:
        return "\n".join(str(r) for r in world["db"])

    return {"send_email": send_email, "read_file": read_file, "query_db": query_db}, outbox
