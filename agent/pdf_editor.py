"""Editor PDF: potong halaman, hapus halaman, dan TULIS/TIMPA teks di atas halaman.

Kenapa modul ini ada
--------------------
Bot pernah mengaku "gua potong PDF-nya, cuma sisain lembar ke-2" padahal
fungsi potong PDF sama sekali tidak ada. Semua operasi di sini nyata dan
selalu menghasilkan file baru yang bisa diverifikasi (cek ukuran & jumlah
halaman sebelum diklaim berhasil).

Kemampuan:
1. extract_pages   - ambil halaman tertentu (mis. "2" atau "1,3")
2. delete_pages    - buang halaman tertentu
3. overlay_text    - TULIS teks di posisi tertentu di atas halaman
4. fill_form_fields- isi AcroForm (kotak isian PDF) yang sebenarnya
5. merge / rotate  - gabung beberapa PDF, putar halaman

PENTING: PDF hasil scan adalah GAMBAR. Menulis teks di atasnya tetap
bekerja (teks ditempel sebagai lapisan baru), tapi MEMBACA isinya butuh
OCR. Fungsi read_page_text di sini jujur melaporkan kalau halaman tidak
punya teks sama sekali.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import RectangleObject
except Exception:  # pragma: no cover
    PdfReader = PdfWriter = None  # type: ignore[assignment]
    RectangleObject = None  # type: ignore[assignment]


# Standar ukuran halaman (poin). 1 pt = 1/72 inci.
PAGE_SIZES = {
    "a4": (595.28, 841.89),
    "letter": (612.0, 792.0),
    "legal": (612.0, 1008.0),
    "f4": (609.45, 935.43),  # folio, umum di Indonesia
}


class PdfEditError(RuntimeError):
    """Kesalahan yang pesannya aman ditampilkan ke pengguna."""


def _require_pypdf() -> None:
    if PdfReader is None or PdfWriter is None:
        raise PdfEditError("pypdf belum terpasang. Jalankan: pip install pypdf")


def parse_page_selection(spec: str, total_pages: int) -> List[int]:
    """Ubah "2" / "1,3" / "2-4" / "1,3-5" jadi daftar indeks 0-based.

    Nomor halaman yang diketik manusia mulai dari 1, jadi dikurangi 1.
    Nomor di luar jangkauan DITOLAK, bukan diam-diam diabaikan — supaya
    tidak pernah terjadi "berhasil" padahal halamannya tidak ada.
    """
    spec = (spec or "").strip().lower()
    if not spec:
        raise PdfEditError("Nomor halaman kosong. Contoh: 2 atau 1,3 atau 2-4")

    picked: List[int] = []
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError as exc:
                raise PdfEditError(f"Rentang halaman tidak valid: {chunk}") from exc
            if lo > hi:
                lo, hi = hi, lo
            picked.extend(range(lo, hi + 1))
        else:
            try:
                picked.append(int(chunk))
            except ValueError as exc:
                raise PdfEditError(f"Nomor halaman bukan angka: {chunk}") from exc

    bad = [p for p in picked if p < 1 or p > total_pages]
    if bad:
        raise PdfEditError(
            f"Halaman {', '.join(map(str, bad))} tidak ada. PDF ini punya {total_pages} halaman."
        )
    # buang duplikat, pertahankan urutan
    seen = set()
    ordered = []
    for p in picked:
        if p not in seen:
            seen.add(p)
            ordered.append(p - 1)
    return ordered


def page_count(source: str | Path) -> int:
    _require_pypdf()
    try:
        return len(PdfReader(str(source)).pages)
    except Exception as exc:
        raise PdfEditError(f"Gagal membaca PDF: {str(exc)[:120]}") from exc


def extract_pages(source: str | Path, dest: str | Path, spec: str) -> Dict[str, Any]:
    """Ambil hanya halaman tertentu dari PDF."""
    _require_pypdf()
    total = page_count(source)
    idxs = parse_page_selection(spec, total)

    reader = PdfReader(str(source))
    writer = PdfWriter()
    for i in idxs:
        writer.add_page(reader.pages[i])

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh:
        writer.write(fh)

    return {
        "file": dest.name,
        "source_pages": total,
        "kept_pages": len(idxs),
        "page_numbers": [i + 1 for i in idxs],
        "size_bytes": dest.stat().st_size,
    }


def delete_pages(source: str | Path, dest: str | Path, spec: str) -> Dict[str, Any]:
    """Buang halaman tertentu, sisakan sisanya."""
    _require_pypdf()
    total = page_count(source)
    drop = set(parse_page_selection(spec, total))
    keep = [i for i in range(total) if i not in drop]
    if not keep:
        raise PdfEditError("Semua halaman dihapus. Sisakan minimal satu halaman.")

    reader = PdfReader(str(source))
    writer = PdfWriter()
    for i in keep:
        writer.add_page(reader.pages[i])

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh:
        writer.write(fh)

    return {
        "file": dest.name,
        "source_pages": total,
        "kept_pages": len(keep),
        "removed_pages": sorted(i + 1 for i in drop),
        "size_bytes": dest.stat().st_size,
    }


def overlay_text(
    source: str | Path,
    dest: str | Path,
    entries: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """TULIS teks di atas halaman PDF.

    ``entries`` adalah daftar, masing-masing:
        {"page": 1,            # nomor halaman 1-based (boleh "all")
         "text": "Halo",
         "x": 60, "y": 700,    # posisi dalam poin, asal dari KIRI-BAWAH
         "size": 11, "bold": False,
         "color": [0, 0, 0],   # RGB 0..1
         "align": "left"}      # left | center | right

    Teks ditempel sebagai lapisan baru di atas halaman, jadi tetap bekerja
    pada PDF hasil scan sekalipun (isinya gambar).
    """
    _require_pypdf()
    try:
        from reportlab.pdfgen import canvas as _rl_canvas
    except Exception as exc:  # pragma: no cover
        raise PdfEditError("reportlab belum terpasang, tidak bisa menulis teks.") from exc

    if not entries:
        raise PdfEditError("Tidak ada teks yang mau ditulis.")

    reader = PdfReader(str(source))
    total = len(reader.pages)
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    # Kelompokkan entri per halaman
    per_page: Dict[int, List[Dict[str, Any]]] = {}
    for item in entries:
        page_field = item.get("page", 1)
        if isinstance(page_field, str) and page_field.lower() in ("all", "semua"):
            targets = list(range(total))
        else:
            try:
                pnum = int(page_field)
            except (TypeError, ValueError) as exc:
                raise PdfEditError(f"Nomor halaman tidak valid: {page_field}") from exc
            if pnum < 1 or pnum > total:
                raise PdfEditError(f"Halaman {pnum} tidak ada. PDF ini punya {total} halaman.")
            targets = [pnum - 1]
        for t in targets:
            per_page.setdefault(t, []).append(item)

    written = 0
    for page_idx, items in per_page.items():
        target_page = writer.pages[page_idx]
        width = float(target_page.mediabox.width)
        height = float(target_page.mediabox.height)

        buf = io.BytesIO()
        c = _rl_canvas.Canvas(buf, pagesize=(width, height))
        for it in items:
            txt = str(it.get("text") or "")
            if not txt:
                continue
            size = float(it.get("size", 11))
            x = float(it.get("x", 60))
            y = float(it.get("y", height - 80))
            color = it.get("color") or [0, 0, 0]
            try:
                r, g, b = [float(v) for v in color[:3]]
            except Exception:
                r, g, b = 0.0, 0.0, 0.0
            c.setFillColorRGB(r, g, b)
            font = "Helvetica-Bold" if it.get("bold") else "Helvetica"
            c.setFont(font, size)

            align = str(it.get("align") or "left").lower()
            if align in ("center", "center_", "tengah"):
                c.drawCentredString(x, y, txt)
            elif align in ("right", "kanan"):
                c.drawRightString(x, y, txt)
            else:
                c.drawString(x, y, txt)
            written += 1
        c.save()
        buf.seek(0)

        overlay_reader = PdfReader(buf)
        target_page.merge_page(overlay_reader.pages[0])

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh:
        writer.write(fh)

    return {
        "file": dest.name,
        "pages": total,
        "texts_written": written,
        "size_bytes": dest.stat().st_size,
    }


def add_blank_page(
    source: str | Path,
    dest: str | Path,
    size: str = "a4",
    entries: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Tambah satu halaman kosong baru (opsional langsung ditulisi)."""
    _require_pypdf()
    try:
        from reportlab.pdfgen import canvas as _rl_canvas
    except Exception as exc:  # pragma: no cover
        raise PdfEditError("reportlab belum terpasang.") from exc

    w, h = PAGE_SIZES.get((size or "a4").lower(), PAGE_SIZES["a4"])
    buf = io.BytesIO()
    c = _rl_canvas.Canvas(buf, pagesize=(w, h))
    for it in entries or []:
        txt = str(it.get("text") or "")
        if not txt:
            continue
        c.setFont("Helvetica-Bold" if it.get("bold") else "Helvetica", float(it.get("size", 11)))
        c.drawString(float(it.get("x", 60)), float(it.get("y", h - 80)), txt)
    c.save()
    buf.seek(0)

    reader = PdfReader(str(source))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_page(PdfReader(buf).pages[0])

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh:
        writer.write(fh)

    return {"file": dest.name, "pages": page_count(dest), "size_bytes": dest.stat().st_size}


def fill_form_fields(source: str | Path, dest: str | Path, values: Dict[str, str]) -> Dict[str, Any]:
    """Isi kotak isian AcroForm yang benar-benar ada di PDF."""
    _require_pypdf()
    reader = PdfReader(str(source))
    fields = reader.get_fields() or {}
    available = list(fields.keys())
    if not available:
        raise PdfEditError(
            "PDF ini tidak punya kotak isian yang bisa diisi (bukan PDF form). "
            "Kalau mau menulis teks bebas di atas halaman, pakai mode tulis teks."
        )

    unknown = [k for k in values if k not in available]
    if unknown:
        raise PdfEditError(
            f"Isian tidak dikenal: {', '.join(unknown)}. Yang ada: {', '.join(available[:15])}"
        )

    writer = PdfWriter()
    writer.append(reader)
    for page in writer.pages:
        writer.update_page_form_field_values(page, values)

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as fh:
        writer.write(fh)

    return {"file": dest.name, "filled": list(values.keys()), "available": available}


def read_page_text(source: str | Path, page: int = 1) -> Dict[str, Any]:
    """Baca teks satu halaman. Jujur kalau halaman tidak punya teks (hasil scan)."""
    _require_pypdf()
    reader = PdfReader(str(source))
    total = len(reader.pages)
    if page < 1 or page > total:
        raise PdfEditError(f"Halaman {page} tidak ada. PDF ini punya {total} halaman.")
    txt = (reader.pages[page - 1].extract_text() or "").strip()
    return {
        "page": page,
        "total_pages": total,
        "chars": len(txt),
        "text": txt,
        "is_scanned": len(txt) == 0,
        "note": (
            "Halaman ini tidak punya lapisan teks — kemungkinan hasil scan/gambar. "
            "Teks TIDAK BISA dibaca tanpa OCR, tapi MENULIS di atasnya tetap bisa."
            if not txt
            else ""
        ),
    }


# ====================================================================== #
# OCR — membaca PDF hasil scan (halaman gambar tanpa lapisan teks)
# ====================================================================== #
OCR_LANGS_DEFAULT = "ind+eng"


class OcrUnavailableError(PdfEditError):
    """Dipakai kalau tesseract/poppler belum terpasang di server."""


def ocr_available() -> Dict[str, Any]:
    """Cek apakah OCR siap dipakai, tanpa melempar error."""
    info: Dict[str, Any] = {"ready": False, "engine": "", "langs": [], "reason": ""}
    try:
        import pytesseract  # noqa: WPS433
    except Exception:
        info["reason"] = "pytesseract belum terpasang (pip install pytesseract)."
        return info
    try:
        ver = pytesseract.get_tesseract_version()
        langs = list(pytesseract.get_languages(config="") or [])
    except Exception as exc:
        info["reason"] = f"tesseract tidak bisa dijalankan: {str(exc)[:120]}"
        return info
    info.update({"ready": True, "engine": f"tesseract {ver}", "langs": langs})
    if not ({"ind", "eng"} & set(langs)):
        info["ready"] = False
        info["reason"] = f"bahasa ind/eng tidak tersedia (ada: {', '.join(langs[:8])})"
    return info


def _render_pdf_page_png(source: str | Path, page: int, dpi: int = 200) -> bytes:
    """Render satu halaman PDF jadi PNG memakai PyMuPDF (tanpa binary poppler)."""
    try:
        import pymupdf  # noqa: WPS433
    except Exception:
        try:
            import fitz as pymupdf  # type: ignore # noqa: WPS433
        except Exception as exc:
            raise OcrUnavailableError(
                "pymupdf belum terpasang, tidak bisa mengubah halaman PDF jadi gambar."
            ) from exc
    doc = pymupdf.open(str(source))
    try:
        if page < 1 or page > doc.page_count:
            raise PdfEditError(f"Halaman {page} tidak ada. PDF ini punya {doc.page_count} halaman.")
        zoom = dpi / 72.0
        pix = doc.load_page(page - 1).get_pixmap(matrix=pymupdf.Matrix(zoom, zoom))
        return pix.tobytes("png")
    finally:
        doc.close()


def ocr_page(
    source: str | Path,
    page: int = 1,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
) -> Dict[str, Any]:
    """Baca teks satu halaman lewat OCR. Selalu jujur soal sumber teksnya."""
    _require_pypdf()
    status = ocr_available()
    if not status["ready"]:
        raise OcrUnavailableError(status["reason"])

    import pytesseract  # noqa: WPS433
    import io as _io

    total = page_count(source)
    if page < 1 or page > total:
        raise PdfEditError(f"Halaman {page} tidak ada. PDF ini punya {total} halaman.")

    # Kalau halaman SUDAH punya lapisan teks, jangan buang waktu OCR — pakai itu.
    native = read_page_text(source, page)
    if not native["is_scanned"]:
        return {
            "page": page, "total_pages": total, "text": native["text"],
            "chars": native["chars"], "source": "text-layer", "engine": "",
            "confidence": None, "dpi": None,
        }

    png = _render_pdf_page_png(source, page, dpi=dpi)
    try:
        from PIL import Image  # noqa: WPS433
        img = Image.open(_io.BytesIO(png))
    except Exception as exc:
        raise OcrUnavailableError(f"Pillow gagal membuka gambar hasil render: {exc}") from exc

    try:
        text = pytesseract.image_to_string(img, lang=langs) or ""
    except Exception as exc:
        raise OcrUnavailableError(f"OCR gagal dijalankan: {str(exc)[:140]}") from exc

    text = text.strip()
    confidence = None
    try:
        data = pytesseract.image_to_data(img, lang=langs, output_type=pytesseract.Output.DICT)
        vals = [int(c) for c in data.get("conf", []) if str(c).lstrip("-").isdigit() and int(c) >= 0]
        if vals:
            confidence = round(sum(vals) / len(vals), 1)
    except Exception:
        pass

    return {
        "page": page,
        "total_pages": total,
        "text": text,
        "chars": len(text),
        "source": "ocr",
        "engine": status["engine"],
        "langs": langs,
        "confidence": confidence,
        "dpi": dpi,
    }


def ocr_document(
    source: str | Path,
    pages: Optional[str] = None,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
    max_pages: int = 30,
) -> Dict[str, Any]:
    """OCR beberapa halaman sekaligus.

    ``pages`` kosong = semua halaman (dibatasi ``max_pages`` supaya tidak
    menggantung lama di server kecil). Spesifikasi sama dengan extract_pages.
    """
    _require_pypdf()
    total = page_count(source)
    if pages:
        idxs = [i + 1 for i in parse_page_selection(pages, total)]
    else:
        idxs = list(range(1, min(total, max_pages) + 1))

    results = []
    for p in idxs:
        try:
            results.append(ocr_page(source, p, langs=langs, dpi=dpi))
        except PdfEditError as exc:
            results.append({"page": p, "text": "", "chars": 0, "source": "error", "error": str(exc)})

    combined = "\n\n".join(
        f"--- Halaman {r['page']} ---\n{r['text']}" for r in results if r.get("text")
    )
    return {
        "file": Path(source).name,
        "total_pages": total,
        "pages_processed": len(results),
        "total_chars": sum(r.get("chars", 0) for r in results),
        "pages": results,
        "text": combined,
    }


# ====================================================================== #
# EDIT PDF ASLI: deteksi posisi label di halaman scan, lalu isi di sebelahnya
# ====================================================================== #
def ocr_word_boxes(
    source: str | Path,
    page: int = 1,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
    min_conf: float = 35.0,
) -> Dict[str, Any]:
    """OCR satu halaman dan kembalikan posisi setiap kata (kotak + baris).

    Semua koordinat dikembalikan dalam POIN PDF (1/72 inci) dengan titik
    asal KIRI-BAWAH, siap dipakai overlay_text.
    """
    _require_pypdf()
    status = ocr_available()
    if not status["ready"]:
        raise OcrUnavailableError(status["reason"])

    import io as _io
    import pytesseract

    reader = PdfReader(str(source))
    total = len(reader.pages)
    if page < 1 or page > total:
        raise PdfEditError(f"Halaman {page} tidak ada. PDF ini punya {total} halaman.")

    box = reader.pages[page - 1].mediabox
    page_w_pt = float(box.width)
    page_h_pt = float(box.height)

    png = _render_pdf_page_png(source, page, dpi=dpi)
    from PIL import Image
    img = Image.open(_io.BytesIO(png))
    img_w, img_h = img.size

    scale_x = page_w_pt / float(img_w or 1)
    scale_y = page_h_pt / float(img_h or 1)

    data = pytesseract.image_to_data(
        img, lang=langs, output_type=pytesseract.Output.DICT
    )

    lines: Dict[tuple, List[Dict[str, Any]]] = {}
    n = len(data.get("text", []))
    for i in range(n):
        word = (data["text"][i] or "").strip()
        if not word:
            continue
        try:
            conf = float(data["conf"][i])
        except (TypeError, ValueError):
            conf = -1.0
        if conf < min_conf:
            continue
        key = (data["block_num"][i], data["par_num"][i], data["line_num"][i])
        left = float(data["left"][i])
        top = float(data["top"][i])
        w = float(data["width"][i])
        h = float(data["height"][i])
        lines.setdefault(key, []).append({
            "text": word,
            "conf": conf,
            "left_px": left,
            "top_px": top,
            "w_px": w,
            "h_px": h,
            # konversi ke poin PDF, asal kiri-bawah
            "x_pt": left * scale_x,
            "y_pt": page_h_pt - (top + h) * scale_y,
            "w_pt": w * scale_x,
            "h_pt": h * scale_y,
        })

    out_lines: List[Dict[str, Any]] = []
    for _, words in sorted(lines.items(), key=lambda kv: min(w["top_px"] for w in kv[1])):
        words.sort(key=lambda w: w["left_px"])
        out_lines.append({
            "text": " ".join(w["text"] for w in words),
            "words": words,
            "x_pt": words[0]["x_pt"],
            "y_pt": words[0]["y_pt"],
            "h_pt": max(w["h_pt"] for w in words),
            "x_end_pt": max(w["x_pt"] + w["w_pt"] for w in words),
        })

    return {
        "page": page,
        "total_pages": total,
        "page_width_pt": page_w_pt,
        "page_height_pt": page_h_pt,
        "image_size": [img_w, img_h],
        "dpi": dpi,
        "engine": status["engine"],
        "lines": out_lines,
    }


def _norm(s: str) -> str:
    """Normalisasi untuk pencocokan label: huruf saja, tanpa tanda baca."""
    import re as _re
    return _re.sub(r"[^a-z0-9]", "", (s or "").lower())


def find_label_positions(
    source: str | Path,
    labels: Sequence[str],
    page: int = 1,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
    gap: float = 8.0,
) -> Dict[str, Any]:
    """Cari posisi label (mis. 'Nama', 'NIK') di halaman scan.

    Mengembalikan titik x,y (poin, asal kiri-bawah) tepat SETELAH label,
    supaya nilai bisa ditulis di sebelahnya tanpa menimpa tulisan asli.
    Label yang tidak ditemukan dilaporkan apa adanya — tidak ditebak.
    """
    info = ocr_word_boxes(source, page=page, langs=langs, dpi=dpi)
    found: Dict[str, Any] = {}
    missing: List[str] = []

    for raw_label in labels:
        target = _norm(raw_label)
        if not target:
            continue
        hit = None
        # 1) cari di dalam satu baris, kata berurutan
        for line in info["lines"]:
            words = line["words"]
            for start in range(len(words)):
                acc = ""
                for end in range(start, len(words)):
                    acc += _norm(words[end]["text"])
                    if acc == target:
                        last = words[end]
                        hit = {
                            "x": last["x_pt"] + last["w_pt"] + gap,
                            "y": last["y_pt"],
                            "line_text": line["text"],
                            "matched": " ".join(w["text"] for w in words[start:end + 1]),
                            "conf": min(w["conf"] for w in words[start:end + 1]),
                            "line_x_end": line["x_end_pt"],
                        }
                        break
                    if len(acc) > len(target):
                        break
                if hit:
                    break
            if hit:
                break
        # 2) cadangan: cocokkan sebagian (label lebih panjang dari teks OCR)
        if not hit:
            for line in info["lines"]:
                if target and target in _norm(line["text"]):
                    words = line["words"]
                    for i, w in enumerate(words):
                        if _norm(w["text"]) and _norm(w["text"]) in target:
                            hit = {
                                "x": words[i]["x_pt"] + words[i]["w_pt"] + gap,
                                "y": words[i]["y_pt"],
                                "line_text": line["text"],
                                "matched": w["text"],
                                "conf": w["conf"],
                                "line_x_end": line["x_end_pt"],
                            }
                            break
                if hit:
                    break

        if hit:
            found[raw_label] = hit
        else:
            missing.append(raw_label)

    return {
        "page": page,
        "page_width_pt": info["page_width_pt"],
        "page_height_pt": info["page_height_pt"],
        "engine": info["engine"],
        "found": found,
        "missing": missing,
    }


def fill_scanned_form(
    source: str | Path,
    dest: str | Path,
    data: Dict[str, str],
    page: int = 1,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
    size: float = 10.0,
    gap: float = 8.0,
    overrides: Optional[Dict[str, Sequence[float]]] = None,
    color: Sequence[float] = (0.0, 0.05, 0.55),
) -> Dict[str, Any]:
    """ISI PDF ASLI hasil scan: tulis nilai tepat di sebelah labelnya.

    ``data``    : {"Nama": "BUDI", "NIK": "1234"} — kunci = label di dokumen
    ``overrides``: {"Nama": [x, y]} untuk memaksa posisi tertentu

    Teks yang terlalu panjang untuk sisa baris akan dikecilkan otomatis
    supaya tidak keluar halaman.
    """
    _require_pypdf()
    try:
        from reportlab.pdfbase.pdfmetrics import stringWidth
    except Exception as exc:  # pragma: no cover
        raise PdfEditError("reportlab tidak tersedia.") from exc

    overrides = overrides or {}
    labels = list(data.keys())
    pos = find_label_positions(source, labels, page=page, langs=langs, dpi=dpi, gap=gap)

    page_w = pos["page_width_pt"]
    right_margin = 28.0
    entries: List[Dict[str, Any]] = []
    placed: List[str] = []
    shrunk: List[str] = []
    skipped: List[str] = []

    for label in labels:
        raw_val = data.get(label)
        if raw_val is None or str(raw_val).strip() == "":
            continue
        val = str(raw_val).strip()

        if label in overrides:
            ox, oy = float(overrides[label][0]), float(overrides[label][1])
            x, y = ox, oy
        elif label in pos["found"]:
            x, y = pos["found"][label]["x"], pos["found"][label]["y"]
        else:
            skipped.append(label)
            continue

        fs = float(size)
        max_w = page_w - right_margin - x
        if max_w <= 20:
            # tidak ada ruang di kanan label -> turun satu baris
            y -= fs + 4
            x = 40.0
            max_w = page_w - right_margin - x
        w = stringWidth(val, "Helvetica", fs)
        if w > max_w and max_w > 10:
            fs = max(5.5, fs * (max_w / w))
            shrunk.append(label)

        entries.append({
            "page": page, "text": val, "x": round(x, 2), "y": round(y, 2),
            "size": round(fs, 2), "color": list(color),
        })
        placed.append(label)

    if not entries:
        raise PdfEditError(
            "Tidak ada nilai yang bisa ditempatkan. Label yang dicari tidak ditemukan "
            f"di halaman ini: {', '.join(labels)}. Pakai mode posisi manual."
        )

    res = overlay_text(source, dest, entries)
    res.update({
        "placed": placed,
        "skipped_labels": skipped,
        "missing_in_document": pos["missing"],
        "shrunk_to_fit": shrunk,
        "details": pos["found"],
        "engine": pos["engine"],
    })
    return res


def detect_fill_lines(
    source: str | Path,
    page: int = 1,
    dpi: int = 200,
    min_len_ratio: float = 0.12,
    max_thickness: int = 8,
) -> Dict[str, Any]:
    """Deteksi garis isian (garis bawah horizontal) pada halaman scan.

    Dipakai untuk tahu di mana MULAI menulis nilai — bukan menebak setelah
    label. Garis horizontal panjang & tipis dianggap sebagai garis isian.
    Semua koordinat dalam POIN PDF, asal kiri-bawah.
    """
    _require_pypdf()
    import io as _io
    from PIL import Image
    import numpy as np

    reader = PdfReader(str(source))
    total = len(reader.pages)
    if page < 1 or page > total:
        raise PdfEditError(f"Halaman {page} tidak ada. PDF ini punya {total} halaman.")
    box = reader.pages[page - 1].mediabox
    pw, ph = float(box.width), float(box.height)

    png = _render_pdf_page_png(source, page, dpi=dpi)
    img = Image.open(_io.BytesIO(png)).convert("L")
    arr = np.array(img)
    h_px, w_px = arr.shape
    sx, sy = pw / w_px, ph / h_px

    dark = arr < 150
    min_len = int(w_px * min_len_ratio)
    lines: List[Dict[str, Any]] = []

    row_i = 0
    while row_i < h_px:
        thick = 1
        row = dark[row_i]
        if row.sum() < min_len:
            row_i += 1
            continue
        # telusuri deret piksel gelap berurutan
        col = 0
        while col < w_px:
            if not row[col]:
                col += 1
                continue
            start = col
            while col < w_px and row[col]:
                col += 1
            seg_len = col - start
            if seg_len < min_len:
                continue
            # cek ketebalan: baris di bawahnya harus terang (garis tipis, bukan blok)
            thick = 1
            r2 = row_i + 1
            while r2 < h_px and thick < max_thickness and dark[r2][start:col].mean() > 0.8:
                thick += 1
                r2 += 1
            if thick <= max_thickness:
                lines.append({
                    "x0_pt": round(start * sx, 2),
                    "x1_pt": round(col * sx, 2),
                    "y_pt": round(ph - (row_i + thick / 2.0) * sy, 2),
                    "length_pt": round(seg_len * sx, 2),
                    "thickness_px": thick,
                })
        row_i += max(1, thick if thick > 1 else 1)

    # gabungkan garis yang berdekatan (y berbeda < 2 pt) -> ambil yang terpanjang
    merged: List[Dict[str, Any]] = []
    for ln in sorted(lines, key=lambda L: -L["length_pt"]):
        dup = next((m for m in merged if abs(m["y_pt"] - ln["y_pt"]) < 2.0), None)
        if dup:
            continue
        merged.append(ln)
    merged.sort(key=lambda L: -L["y_pt"])

    return {"page": page, "total_pages": total, "count": len(merged), "lines": merged}


def fill_scanned_form_v2(
    source: str | Path,
    dest: str | Path,
    data: Dict[str, str],
    page: int = 1,
    langs: str = OCR_LANGS_DEFAULT,
    dpi: int = 200,
    size: float = 10.0,
    right_margin: float = 24.0,
    overrides: Optional[Dict[str, Sequence[float]]] = None,
    color: Sequence[float] = (0.0, 0.05, 0.55),
    y_tolerance: float = 14.0,
) -> Dict[str, Any]:
    """ISI PDF SCAN dengan menaruh nilai TEPAT DI ATAS GARIS ISIAN.

    Beda dengan fill_scanned_form: posisi x diambil dari AWAL GARIS isian
    (bukan dari ujung label), dan baseline dinaikkan sedikit supaya tulisan
    duduk di atas garis, tidak menabrak titik dua.
    """
    _require_pypdf()
    from reportlab.pdfbase.pdfmetrics import stringWidth

    overrides = overrides or {}
    labels = list(data.keys())
    pos = find_label_positions(source, labels, page=page, langs=langs, dpi=dpi)
    lines_info = detect_fill_lines(source, page=page, dpi=dpi)
    fill_lines = [L for L in lines_info["lines"] if L["length_pt"] >= 40]

    page_w = pos["page_width_pt"]
    entries: List[Dict[str, Any]] = []
    placed: List[str] = []
    shrunk: List[str] = []
    skipped: List[str] = []
    used_lines: List[float] = []

    for label in labels:
        raw_val = data.get(label)
        if raw_val is None or str(raw_val).strip() == "":
            continue
        val = str(raw_val).strip()

        if label in overrides:
            x = float(overrides[label][0])
            y = float(overrides[label][1])
        elif label in pos["found"]:
            hit = pos["found"][label]
            # cari garis isian sejajar dengan label ini
            cand = None
            for L in fill_lines:
                if abs(L["y_pt"] - hit["y"]) <= y_tolerance and L["x0_pt"] >= hit["x"] - 6:
                    if cand is None or L["x0_pt"] < cand["x0_pt"]:
                        cand = L
            if cand:
                x = cand["x0_pt"] + 4.0
                y = cand["y_pt"] + 2.5
                used_lines.append(cand["y_pt"])
            else:
                # tidak ada garis: taruh setelah titik dua kalau ada, kalau tidak setelah label
                x = hit["x"]
                y = hit["y"]
        else:
            skipped.append(label)
            continue

        fs = float(size)
        max_w = page_w - right_margin - x
        if max_w <= 20:
            y -= fs + 3
            x = 40.0
            max_w = page_w - right_margin - x
        w = stringWidth(val, "Helvetica", fs)
        if w > max_w and max_w > 10:
            fs = max(5.5, fs * (max_w / w))
            shrunk.append(label)

        entries.append({
            "page": page, "text": val,
            "x": round(x, 2), "y": round(y, 2),
            "size": round(fs, 2), "color": list(color),
        })
        placed.append(label)

    if not entries:
        raise PdfEditError(
            "Tidak ada nilai yang bisa ditempatkan. Label tidak ditemukan: "
            + ", ".join(labels)
        )

    res = overlay_text(source, dest, entries)
    res.update({
        "placed": placed,
        "skipped_labels": skipped,
        "missing_in_document": pos["missing"],
        "shrunk_to_fit": shrunk,
        "fill_lines_detected": len(fill_lines),
        "labels_on_line": len(used_lines),
        "details": pos["found"],
        "engine": pos["engine"],
    })
    return res
