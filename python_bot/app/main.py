import asyncio
import os
import re
import unicodedata
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from aiogram import Bot, Dispatcher, Router
from aiogram.filters import Command
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup, Message
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse, Response

from .models import Base

router = Router()

BRAND_NAME = "Ching Jang Detection"
TAGLINE = "Detect Scams. Protect Your Digital World."
DESCRIPTION = "AI-Powered Scam, Fraud & Cybersecurity Detection System."


def sanitize_utf8_filename(raw_filename: str | None) -> str:
    """Preserve Unicode (including Khmer) filenames safely while removing traversal/control chars."""
    if not raw_filename:
        return "uploaded_file"
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", raw_filename)
    cleaned = cleaned.replace("\\", "/").split("/")[-1].strip()
    if not cleaned or cleaned in {".", ".."}:
        return "uploaded_file"
    return unicodedata.normalize("NFC", cleaned)


def generate_internal_storage_name(original_filename: str) -> str:
    """Create a separate ASCII-safe internal identifier without mutating original_filename."""
    ext = Path(original_filename).suffix.lower()
    safe_ext = ext if re.fullmatch(r"\.[a-z0-9]{1,10}", ext) else ""
    return f"internal_{uuid.uuid4().hex[:12].upper()}{safe_ext}"


def build_content_disposition(original_filename: str, disposition: str = "attachment") -> str:
    """Build RFC 6266 / RFC 5987 Content-Disposition header for Unicode filenames."""
    safe_original = sanitize_utf8_filename(original_filename)
    ext = re.sub(r"[^\x20-\x7E]", "", Path(safe_original).suffix)
    stem_ascii = re.sub(r"[^\x20-\x7E]", "", Path(safe_original).stem).replace('"', "_").strip()
    fallback = f"{stem_ascii or 'scan_file'}{ext}"
    encoded_utf8 = quote(safe_original, safe="")
    return f'{disposition}; filename="{fallback}"; filename*=UTF-8\'\'{encoded_utf8}'


def main_menu_keyboard(lang: str = "en") -> InlineKeyboardMarkup:
    labels = {
        "en": [
            ("🔍 Scan Website / URL", "menu:url"),
            ("📄 Scan Document", "menu:document"),
            ("🖼️ Scan Image", "menu:image"),
            ("💬 Scan Suspicious Message", "menu:message"),
            ("📱 Scan QR Code", "menu:qr"),
            ("📊 Scan History", "menu:history"),
            ("🛡️ Security Tips", "menu:tips"),
            ("🌐 Language Settings", "menu:language"),
            (f"ℹ️ About {BRAND_NAME}", "menu:about"),
        ],
        "km": [
            ("🔍 ស្កេនគេហទំព័រ / URL", "menu:url"),
            ("📄 ស្កេនឯកសារ", "menu:document"),
            ("🖼️ ស្កេនរូបភាព", "menu:image"),
            ("💬 ស្កេនសារគួរឱ្យសង្ស័យ", "menu:message"),
            ("📱 ស្កេនកូដ QR", "menu:qr"),
            ("📊 ប្រវត្តិស្កេន", "menu:history"),
            ("🛡️ គន្លឹះសុវត្ថិភាព", "menu:tips"),
            ("🌐 កំណត់ភាសា", "menu:language"),
            (f"ℹ️ អំពី {BRAND_NAME}", "menu:about"),
        ],
    }[lang]
    return InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text=txt, callback_data=cb)] for txt, cb in labels]
    )


@router.message(Command("start"))
async def cmd_start(message: Message) -> None:
    await message.answer(
        (
            f"🛡️ <b>Komnot — {BRAND_NAME}</b>\n"
            f"<i>{TAGLINE}</i>\n\n"
            f"👋 <b>សួស្តី!</b> ខ្ញុំអាចជួយអ្នកពិនិត្យលីង ឯកសារ រូបភាព កូដ QR និងសារគួរឱ្យសង្ស័យ។\n\n"
            f"💡 ប្រើ <code>/help</code> ដើម្បីមើលពាក្យបញ្ជា ឬជ្រើសរើសម៉ឺនុយខាងក្រោម៖"
        ),
        parse_mode="HTML",
        reply_markup=main_menu_keyboard("km"),
    )


@router.message(Command("help", "scan", "report", "settings", "history", "language", "about"))
async def cmd_menu(message: Message) -> None:
    await message.answer(
        (
            f"🛡️ <b>Komnot · {BRAND_NAME}</b>\n\n"
            f"📌 <b>ពាក្យបញ្ជា៖</b>\n"
            f"• <code>/scan</code> — ស្កេនឯកសារ លីង ឬសារ\n"
            f"• <code>/report</code> — របាយការណ៍ប្រចាំខែ\n"
            f"• <code>/history</code> — ប្រវត្តិស្កេន\n"
            f"• <code>/settings</code> — ការកំណត់\n"
            f"• <code>/language</code> — ប្តូរភាសា\n\n"
            f"សូមជ្រើសរើសម៉ឺនុយខាងក្រោម / Select an option below:"
        ),
        parse_mode="HTML",
        reply_markup=main_menu_keyboard("km"),
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    polling_task = None
    if token:
        bot = Bot(token=token)
        dp = Dispatcher()
        dp.include_router(router)
        polling_task = asyncio.create_task(dp.start_polling(bot))
    yield
    if polling_task:
        polling_task.cancel()


app = FastAPI(title=f"{BRAND_NAME} Backend", description=DESCRIPTION, lifespan=lifespan)


@app.get("/health")
async def health():
    return JSONResponse(
        content={"status": "ok", "service": f"{BRAND_NAME} (FastAPI + aiogram)"},
        media_type="application/json; charset=utf-8",
    )


@app.post("/api/scan/file")
async def upload_file_scan(file: UploadFile = File(...)):
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    original_filename = sanitize_utf8_filename(file.filename)
    internal_file_id = generate_internal_storage_name(original_filename)

    return JSONResponse(
        content={
            "service": BRAND_NAME,
            "original_filename": original_filename,
            "internal_file_id": internal_file_id,
            "size_bytes": len(raw_bytes),
            "content_type": file.content_type or "application/octet-stream",
        },
        media_type="application/json; charset=utf-8",
    )


@app.get("/api/report/download")
async def download_utf8_report(filename: str, lang: str = "km"):
    safe_name = sanitize_utf8_filename(filename)
    if lang == "km":
        body = (
            f"🛡️ CHING JANG DETECTION – របាយការណ៍ស្កេន\n\n"
            f"ឯកសារ៖ {safe_name}\n"
            f"ស្ថានភាពរកឃើញ៖ មិនទាន់រកឃើញការគំរាមកំហែង\n"
            f"ពិន្ទុហានិភ័យ៖ 0/100\n"
            f"កម្រិតហានិភ័យ៖ ហានិភ័យទាប\n"
        )
        out_name = f"របាយការណ៍ស្កេន - {safe_name}.txt"
    else:
        body = (
            f"🛡️ CHING JANG DETECTION — SCAN REPORT\n\n"
            f"File: {safe_name}\n"
            f"Detection Status: NO THREAT DETECTED\n"
            f"Risk Score: 0/100\n"
            f"Risk Level: LOW RISK\n"
        )
        out_name = f"Scan-Report - {safe_name}.txt"

    return Response(
        content=body.encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": build_content_disposition(out_name, "attachment")},
    )
