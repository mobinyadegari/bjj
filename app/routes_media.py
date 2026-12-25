import mimetypes
import os
import re
import secrets
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse

from . import config
from .deps import can_create_education, get_current_user
from .models import User

router = APIRouter(prefix="/api/media", tags=["media"])

MEDIA_DIR = config.DATA_DIR / "media"
MEDIA_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTS = {".mp4", ".mov", ".webm", ".m4v", ".mkv", ".avi"}
MAX_VIDEO_BYTES = int(os.getenv("MAX_VIDEO_BYTES", str(100 * 1024 * 1024)))  # 100 MB
_SAFE_NAME_RX = re.compile(r"^[a-zA-Z0-9_.-]+$")
_RANGE_RX = re.compile(r"^bytes=(\d*)-(\d*)$")


def _safe_ext(filename: str, content_type: str) -> str:
    ext = Path(filename or "").suffix.lower()
    if ext in ALLOWED_EXTS:
        return ext
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct == "video/webm":
        return ".webm"
    if ct == "video/quicktime":
        return ".mov"
    if ct == "video/x-matroska":
        return ".mkv"
    return ".mp4"


@router.post("/upload")
async def upload_media(
    request: Request,
    filename: str = Query(default="video.mp4"),
    actor: User = Depends(get_current_user),
):
    if not can_create_education(actor):
        raise HTTPException(403, "دسترسی آپلود ویدیوی آموزشی را ندارید.")

    ext = _safe_ext(filename, request.headers.get("content-type", ""))
    file_id = secrets.token_hex(12)
    stored_name = f"{file_id}{ext}"
    target = MEDIA_DIR / stored_name

    total = 0
    try:
        with target.open("wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_VIDEO_BYTES:
                    fh.close()
                    target.unlink(missing_ok=True)
                    raise HTTPException(413, "حجم ویدیو بیشتر از حد مجاز (۱۰۰ مگابایت) است.")
                fh.write(chunk)
    except HTTPException:
        raise
    except Exception:
        target.unlink(missing_ok=True)
        raise HTTPException(500, "خطا در ذخیره‌سازی فایل ویدیو روی سرور.")

    if total == 0:
        target.unlink(missing_ok=True)
        raise HTTPException(422, "فایل ارسالی خالی است.")

    return {
        "url": f"/api/media/{stored_name}",
        "filename": stored_name,
        "size": total,
    }


def _iter_file(path: Path, start: int, end: int, chunk_size: int = 1024 * 256):
    with path.open("rb") as fh:
        fh.seek(start)
        remaining = end - start + 1
        while remaining > 0:
            data = fh.read(min(chunk_size, remaining))
            if not data:
                break
            remaining -= len(data)
            yield data


@router.get("/{filename}")
def get_media(filename: str, request: Request):
    if not _SAFE_NAME_RX.match(filename) or ".." in filename:
        raise HTTPException(400, "نام فایل نامعتبر است.")
    path = (MEDIA_DIR / filename).resolve()
    if MEDIA_DIR.resolve() not in path.parents or not path.is_file():
        raise HTTPException(404, "فایل ویدیو پیدا نشد.")

    file_size = path.stat().st_size
    media_type = mimetypes.guess_type(path.name)[0] or "video/mp4"
    range_header = request.headers.get("range", "").strip()

    cors_headers = {
        "Accept-Ranges": "bytes",
        "Access-Control-Allow-Origin": "*",
        "Cache-Control": "public, max-age=86400",
    }

    if not range_header:
        return FileResponse(path, media_type=media_type, headers=cors_headers)

    match = _RANGE_RX.match(range_header)
    if not match:
        return FileResponse(path, media_type=media_type, headers=cors_headers)

    start_s, end_s = match.groups()
    start = int(start_s) if start_s else 0
    end = int(end_s) if end_s else file_size - 1
    if start >= file_size or end < start:
        raise HTTPException(416, "بازه درخواستی نامعتبر است.")
    end = min(end, file_size - 1)
    content_length = end - start + 1

    headers = {
        **cors_headers,
        "Content-Range": f"bytes {start}-{end}/{file_size}",
        "Content-Length": str(content_length),
    }
    return StreamingResponse(
        _iter_file(path, start, end),
        status_code=206,
        media_type=media_type,
        headers=headers,
    )
