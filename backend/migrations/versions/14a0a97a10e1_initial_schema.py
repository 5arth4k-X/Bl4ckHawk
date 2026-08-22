"""initial schema

Revision ID: 14a0a97a10e1
Revises:
Create Date: 2026-07-18 12:19:56.754742

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '14a0a97a10e1'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "iocs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("ioc_type", sa.String(length=20), nullable=False),
        sa.Column("ioc_value", sa.String(length=512), nullable=False),
        sa.Column("source_summary", postgresql.JSON(astext_type=sa.Text()), nullable=True),
        sa.Column("threat_score", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(length=20), nullable=True),
        sa.Column("tags", postgresql.JSON(astext_type=sa.Text()), nullable=True),
        sa.Column("timestamp", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_iocs_ioc_type", "iocs", ["ioc_type"])
    op.create_index("ix_iocs_ioc_value", "iocs", ["ioc_value"])
    op.create_index("ix_iocs_timestamp", "iocs", ["timestamp"])

    op.create_table(
        "cves",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("cve_id", sa.String(length=30), nullable=False),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(length=20), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("cwe", sa.String(length=50), nullable=True),
        sa.Column("affected_products", postgresql.JSON(astext_type=sa.Text()), nullable=True),
        sa.Column("references", postgresql.JSON(astext_type=sa.Text()), nullable=True),
        sa.Column("in_cisa_kev", sa.Boolean(), nullable=True),
        sa.Column("published_date", sa.DateTime(), nullable=True),
        sa.Column("cached_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("cve_id"),
    )
    op.create_index("ix_cves_cve_id", "cves", ["cve_id"])

    op.create_table(
        "reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("report_name", sa.String(length=255), nullable=False),
        sa.Column("ioc", sa.String(length=512), nullable=False),
        sa.Column("generated_on", sa.DateTime(), nullable=True),
        sa.Column("pdf_path", sa.String(length=512), nullable=False),
    )

    op.create_table(
        "threat_intel_cache",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("ioc", sa.String(length=512), nullable=False),
        sa.Column("source", sa.String(length=50), nullable=False),
        sa.Column("response", postgresql.JSON(astext_type=sa.Text()), nullable=True),
        sa.Column("last_updated", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("ioc", "source", name="uq_ioc_source"),
    )
    op.create_index("ix_threat_intel_cache_ioc", "threat_intel_cache", ["ioc"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("threat_intel_cache")
    op.drop_table("reports")
    op.drop_index("ix_cves_cve_id", table_name="cves")
    op.drop_table("cves")
    op.drop_index("ix_iocs_timestamp", table_name="iocs")
    op.drop_index("ix_iocs_ioc_value", table_name="iocs")
    op.drop_index("ix_iocs_ioc_type", table_name="iocs")
    op.drop_table("iocs")
