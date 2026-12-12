"""Minimal sample orders service for demonstrating Gatekeeper AI on a pull request."""

from __future__ import annotations

import sqlite3
from typing import Any


def get_order_by_id(conn: sqlite3.Connection, order_id: int) -> tuple[Any, ...] | None:
    """Fetch a single order using a parameterized SQL query."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, customer_email, amount_cents, status FROM orders WHERE id = ?",
        (order_id,),
    )
    return cursor.fetchone()
