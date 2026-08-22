"""add ioc origin and status columns

Adds `origin` (manual / feed_import / taxii) and `status` (pending /
enriched / failed / invalid) to `iocs`, so bulk feed/TAXII imports can be
tracked and shown in the UI instead of only appearing once background
enrichment silently finishes.

Revision ID: b1d4cee3c159
Revises: 14a0a97a10e1
Create Date: 2026-08-06 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b1d4cee3c159'
down_revision: Union[str, Sequence[str], None] = '14a0a97a10e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "iocs",
        sa.Column("origin", sa.String(length=20), nullable=False, server_default="manual"),
    )
    op.add_column(
        "iocs",
        sa.Column("status", sa.String(length=20), nullable=False, server_default="enriched"),
    )
    op.create_index("ix_iocs_origin", "iocs", ["origin"])
    op.create_index("ix_iocs_status", "iocs", ["status"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_iocs_status", table_name="iocs")
    op.drop_index("ix_iocs_origin", table_name="iocs")
    op.drop_column("iocs", "status")
    op.drop_column("iocs", "origin")
