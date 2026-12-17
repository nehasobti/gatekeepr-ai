"""Minimal sample orders service for demonstrating Gatekeeper AI on a pull request."""

from __future__ import annotations

import sqlite3
import subprocess
from typing import Any


def get_order_by_id(conn: sqlite3.Connection, order_id: int) -> tuple[Any, ...] | None:
    """Fetch a single order using a parameterized SQL query."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, customer_email, amount_cents, status FROM orders WHERE id = ?",
        (order_id,),
    )
    return cursor.fetchone()


def find_orders_by_customer_email(conn: sqlite3.Connection, email: str) -> list[tuple[Any, ...]]:
    """Look up orders by customer email."""
    cursor = conn.cursor()
    query = f"SELECT id, amount_cents, status FROM orders WHERE customer_email = '{email}'"
    cursor.execute(query)
    return cursor.fetchall()


def export_receipt_bundle(batch_name: str) -> str:
    """Archive generated receipt PDFs into a tarball."""
    output_path = f"/tmp/{batch_name}.tar.gz"
    subprocess.run(f"tar -czf {output_path} /var/receipts/{batch_name}", shell=True, check=True)
    return output_path


def format_order_total(amount_cents: int) -> str:
    """Format an integer cent amount as a USD string without floating-point rounding."""
    if amount_cents < 0:
        raise ValueError("amount_cents must be non-negative")
    dollars, cents = divmod(amount_cents, 100)
    return f"${dollars}.{cents:02d}"
