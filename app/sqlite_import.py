"""انتقال یک‌باره‌ی داده‌های قبلی SQLite به PostgreSQL (فقط وقتی مقصد خالی است)."""
import logging
from datetime import datetime, timezone

from sqlalchemy import Engine, create_engine, func, inspect, select, text

from . import config
from .db import Base

log = logging.getLogger("academy")


def import_sqlite(target: Engine) -> None:
    """فایل SQLite دست‌نخورده می‌ماند؛ همه‌ی ردیف‌ها در یک تراکنش کپی می‌شوند."""
    path = config.DATA_DIR / "academy.db"
    if target.dialect.name != "postgresql" or not path.exists():
        return
    source = create_engine(f"sqlite:///{path}")
    try:
        with source.connect() as src, target.begin() as dst:
            # اگر مقصد هر داده‌ای داشته باشد، چیزی کپی نمی‌شود
            if any(dst.execute(select(t).limit(1)).first() for t in Base.metadata.sorted_tables):
                return
            insp = inspect(src)
            names = set(insp.get_table_names())
            for table in Base.metadata.sorted_tables:  # والدها قبل از فرزندها
                if table.name not in names:
                    continue
                have = {c["name"] for c in insp.get_columns(table.name)}
                query = select(*[c for c in table.columns if c.name in have])
                if "seq" in table.columns:
                    query = query.order_by(table.c.seq)
                rows = [
                    {
                        k: v.replace(tzinfo=timezone.utc) if isinstance(v, datetime) and v.tzinfo is None else v
                        for k, v in row.items()
                    }
                    for row in src.execute(query).mappings()
                ]
                if rows:
                    dst.execute(table.insert(), rows)
                # شناسه‌های خودکار باید بعد از بزرگ‌ترین مقدار کپی‌شده ادامه پیدا کنند
                for col in table.primary_key.columns:
                    if col.name in ("seq", "id") and col.type.python_type is int:
                        top = dst.scalar(select(func.max(col)))
                        if top:
                            dst.execute(
                                text("SELECT setval(pg_get_serial_sequence(:t, :c), :v)"),
                                {"t": table.name, "c": col.name, "v": top},
                            )
                log.info("sqlite import: %s rows=%d", table.name, len(rows))
    finally:
        source.dispose()


def log_row_counts(target: Engine) -> None:
    with target.connect() as conn:
        counts = " ".join(
            f"{t.name}={conn.scalar(select(func.count()).select_from(t))}" for t in Base.metadata.sorted_tables
        )
    log.info("database ready: %s %s", target.dialect.name, counts)
