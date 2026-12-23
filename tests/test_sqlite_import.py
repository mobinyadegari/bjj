import os

import pytest
from sqlalchemy import create_engine, select

from app import config
from app.db import Base, engine
from app.models import AuditLog, Award, User
from app.sqlite_import import import_sqlite


@pytest.mark.skipif(engine.dialect.name != "postgresql", reason="needs PostgreSQL")
def test_import_copies_once_and_keeps_sequences():
    path = config.DATA_DIR / "academy.db"
    source = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(source)
    with source.begin() as c:
        c.execute(User.__table__.insert(), {"id": "u1", "full_name": "علی", "role": "superAdmin"})
        c.execute(Award.__table__.insert(), {"seq": 7, "id": "a1", "user_id": "u1"})
        c.execute(AuditLog.__table__.insert(), {"id": 9, "action": "x", "details": {"a": 1}})
    try:
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        import_sqlite(engine)
        import_sqlite(engine)  # بار دوم نباید تکرار کند
        with engine.begin() as c:
            assert [r.id for r in c.execute(select(User.__table__))] == ["u1"]
            assert c.execute(select(AuditLog.__table__)).one().details == {"a": 1}
            assert c.execute(Award.__table__.insert(), {"id": "a2", "user_id": "u1"}).inserted_primary_key[0] == 8
            assert c.execute(AuditLog.__table__.insert(), {"action": "y"}).inserted_primary_key[0] == 10
    finally:
        os.remove(path)
