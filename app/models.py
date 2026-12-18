from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Engagement(Base):
    __tablename__ = "engagements"
    id: Mapped[int] = mapped_column(primary_key=True)
    client: Mapped[str] = mapped_column(String(200))
    scope: Mapped[str] = mapped_column(Text, default="")
    rules_of_engagement: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="engagement", cascade="all, delete-orphan"
    )
    drafts: Mapped[list["Draft"]] = relationship(
        cascade="all, delete-orphan", order_by="Draft.id"
    )


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    title: Mapped[str] = mapped_column(String(300))
    owasp_category: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20), default="Medium")
    affected_url: Mapped[str] = mapped_column(String(500), default="")
    steps: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    cvss_vector: Mapped[str] = mapped_column(String(80), default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="Open")  # Open or Resolved
    reported_by: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    engagement: Mapped[Engagement] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    retests: Mapped[list["Retest"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan",
        order_by="Retest.id"
    )


class Draft(Base):
    """An unreviewed import from a ZAP or Burp export, waiting to be promoted
    into a real Finding (with CVSS and an OWASP category chosen by the tester)
    or dismissed. dedup_key stops the same alert/request being imported twice."""
    __tablename__ = "drafts"
    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagements.id"))
    source: Mapped[str] = mapped_column(String(10))  # "zap" or "burp"
    title: Mapped[str] = mapped_column(String(300))
    risk: Mapped[str] = mapped_column(String(20), default="")       # ZAP risk, if known
    method: Mapped[str] = mapped_column(String(10), default="")
    url: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    solution: Mapped[str] = mapped_column(Text, default="")
    raw_request: Mapped[str] = mapped_column(Text, default="")
    raw_response: Mapped[str] = mapped_column(Text, default="")
    dedup_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Retest(Base):
    __tablename__ = "retests"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    result: Mapped[str] = mapped_column(String(20))  # Fixed, Partially fixed, Not fixed
    notes: Mapped[str] = mapped_column(Text, default="")
    tested_by: Mapped[str] = mapped_column(String(80), default="")
    tested_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finding: Mapped["Finding"] = relationship(back_populates="retests")


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    original_name: Mapped[str] = mapped_column(String(300))
    stored_name: Mapped[str] = mapped_column(String(100))  # random name on disk
    sha256: Mapped[str] = mapped_column(String(64))
    caption: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finding: Mapped[Finding] = relationship(back_populates="evidence")
