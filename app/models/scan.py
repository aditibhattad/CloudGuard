
from sqlalchemy import Column, Integer, String, DateTime, JSON
from datetime import datetime

from app.database.database import Base


class Scan(Base):

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)

    filename = Column(String, nullable=False)

    status = Column(String, nullable=False)

    total_findings = Column(Integer, default=0)

    risk_score = Column(Integer, default=0)

    risk_level = Column(String, nullable=False)

    findings = Column(JSON, nullable=False)

    created_at = Column(DateTime, default=datetime.utcnow)
