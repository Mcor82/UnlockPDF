"""
PDF Unlocker engine - Viking Fire Protection Inc.
Same PDF-unlocking logic as PDFUnlocker_v2.py (copied unchanged), minus the console
screens, plus unlock_many() which works on uploaded bytes for the web app.
Removes password restrictions, digital signatures (the visible seal is kept on the
page), usage rights, locked stamps / markups, read-only and locked form fields,
XFA forms, locked layers and the PDF/A read-only flag. Portfolios are opened and
every PDF inside is extracted and unlocked.
"""
import io
import os
import re
import stat
import tempfile
import zipfile
from pathlib import Path

import pymupdf

# ---------------------------------------------------------------------------
# File-system locks
# ---------------------------------------------------------------------------
def clear_file_locks(path: Path) -> bool:
    changed = False
    try:
        mode = os.stat(path).st_mode
        if not mode & stat.S_IWRITE:
            os.chmod(path, mode | stat.S_IWRITE)
            changed = True
    except OSError:
        pass
    if os.name == "nt":
        zone = str(path) + ":Zone.Identifier"
        try:
            if os.path.exists(zone):
                os.remove(zone)
                changed = True
        except OSError:
            pass
    return changed


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# PDF-level locks
# ---------------------------------------------------------------------------
PDFA_PATTERNS = [
    r'\s+pdfaid:(part|conformance|amd|rev)\s*=\s*"[^"]*"',
    r"\s+pdfaid:(part|conformance|amd|rev)\s*=\s*'[^']*'",
    r"<pdfaid:(part|conformance|amd|rev)>[^<]*</pdfaid:\1>",
    r"<pdfaid:(part|conformance|amd|rev)\s*/>",
]

# Annotation flags that block editing: ReadOnly (64), Locked (128), LockedContents (512)
ANNOT_LOCK_BITS = 64 | 128 | 512
# Field flag ReadOnly (bit 1)
FIELD_READONLY_BIT = 1

# Catalog entries that restrict or freeze the document
CATALOG_LOCK_KEYS = ["Perms", "Legal", "DSS", "NeedsRendering"]


def key_exists(doc, xref, key):
    try:
        return doc.xref_get_key(xref, key)[0] != "null"
    except Exception:
        return False


def get_int(doc, xref, key):
    try:
        t, v = doc.xref_get_key(xref, key)
        return int(float(v)) if t == "int" or t == "float" else 0
    except Exception:
        return 0


def xref_list(doc, xref, key):
    """Returns the object numbers referenced in an array entry."""
    try:
        t, v = doc.xref_get_key(xref, key)
    except Exception:
        return [], None
    if t == "xref":                                   # indirect array
        holder = int(v.split()[0])
        v = doc.xref_object(holder, compressed=True)
        return [int(n) for n in re.findall(r"(\d+)\s+0\s+R", v)], holder
    if t == "array":
        return [int(n) for n in re.findall(r"(\d+)\s+0\s+R", v)], None
    return [], None


def set_xref_list(doc, xref, key, holder, refs):
    value = "[" + " ".join(f"{r} 0 R" for r in refs) + "]"
    if holder:
        doc.update_object(holder, value)
    else:
        doc.xref_set_key(xref, key, value)


def is_signature(doc, xref) -> bool:
    """True if the field (or its parent) is a signature field."""
    seen = set()
    while xref and xref not in seen:
        seen.add(xref)
        if doc.xref_get_key(xref, "FT") == ("name", "/Sig"):
            return True
        t, v = doc.xref_get_key(xref, "Parent")
        xref = int(v.split()[0]) if t == "xref" else 0
    return False


def sig_root(doc, xref):
    """Top-most field object of a signature widget."""
    seen = set()
    while xref not in seen:
        seen.add(xref)
        t, v = doc.xref_get_key(xref, "Parent")
        if t != "xref":
            break
        xref = int(v.split()[0])
    return xref


def find_locks(doc) -> list:
    """Lists every lock found in the document."""
    found = set()
    if doc.is_encrypted or (doc.metadata or {}).get("encryption"):
        found.add("encryption")
    cat = doc.pdf_catalog()
    if key_exists(doc, cat, "Perms"):
        found.add("certification / usage rights")
    for k in ("Legal", "DSS", "NeedsRendering"):
        if key_exists(doc, cat, k):
            found.add("signature data")
    if key_exists(doc, cat, "AcroForm/SigFlags"):
        found.add("signature flags")
    if key_exists(doc, cat, "AcroForm/XFA"):
        found.add("XFA form")
    if key_exists(doc, cat, "OCProperties/D/Locked"):
        found.add("locked layers")
    for xref in range(1, doc.xref_length()):
        try:
            if not doc.xref_is_stream(xref) and doc.xref_get_key(xref, "Type") == ("name", "/Sig"):
                found.add("signatures")
            if key_exists(doc, xref, "ByteRange"):
                found.add("signatures")
            if doc.xref_get_key(xref, "FT") == ("name", "/Sig"):
                found.add("signatures")
            if key_exists(doc, xref, "Lock"):
                found.add("field locks")
            if key_exists(doc, xref, "Subtype") and key_exists(doc, xref, "Rect"):
                if get_int(doc, xref, "F") & ANNOT_LOCK_BITS:
                    found.add("locked markups / stamps")
            if key_exists(doc, xref, "FT") and get_int(doc, xref, "Ff") & FIELD_READONLY_BIT:
                found.add("read-only fields")
        except Exception:
            continue
    try:
        if "pdfaid:" in (doc.get_xml_metadata() or ""):
            found.add("PDF/A")
    except Exception:
        pass
    return sorted(found)


def is_portfolio(doc) -> bool:
    return key_exists(doc, doc.pdf_catalog(), "Collection")


# --- Signature flattening: keep the visible seal, drop the signature --------
def _appearance_xref(doc, annot_xref):
    t, v = doc.xref_get_key(annot_xref, "AP/N")
    if t == "xref":
        xref = int(v.split()[0])
        if doc.xref_is_stream(xref):
            return xref
        # /N can be a dictionary of states; use the current /AS state
        t2, state = doc.xref_get_key(annot_xref, "AS")
        if t2 == "name":
            t3, v3 = doc.xref_get_key(xref, state.lstrip("/"))
            if t3 == "xref":
                return int(v3.split()[0])
    return 0


def _nums(text):
    return [float(n) for n in re.findall(r"-?\d*\.?\d+(?:[eE]-?\d+)?", text or "")]


def _flatten_into_page(doc, page, annot_xref, idx):
    """Draws the annotation's appearance permanently into the page content."""
    form = _appearance_xref(doc, annot_xref)
    if not form:
        return
    rect = _nums(doc.xref_get_key(annot_xref, "Rect")[1])
    bbox = _nums(doc.xref_get_key(form, "BBox")[1])
    if len(rect) != 4 or len(bbox) != 4:
        return
    if get_int(doc, annot_xref, "F") & 2:            # hidden annotation
        return
    mtx = _nums(doc.xref_get_key(form, "Matrix")[1])
    if len(mtx) != 6:
        mtx = [1, 0, 0, 1, 0, 0]
    m = pymupdf.Matrix(*mtx)
    box = pymupdf.Rect(*bbox).transform(m)
    r = pymupdf.Rect(min(rect[0], rect[2]), min(rect[1], rect[3]),
                     max(rect[0], rect[2]), max(rect[1], rect[3]))
    if box.width <= 0 or box.height <= 0 or r.is_empty:
        return
    a = pymupdf.Matrix(r.width / box.width, 0, 0, r.height / box.height,
                       r.x0 - box.x0 * r.width / box.width,
                       r.y0 - box.y0 * r.height / box.height)
    name = f"FlatSig{annot_xref}_{idx}"

    # register the form in the page resources (copy inherited resources if needed)
    t, v = doc.xref_get_key(page.xref, "Resources")
    if t == "null":
        parent = page.xref
        while t == "null":
            tp, vp = doc.xref_get_key(parent, "Parent")
            if tp != "xref":
                break
            parent = int(vp.split()[0])
            t, v = doc.xref_get_key(parent, "Resources")
        doc.xref_set_key(page.xref, "Resources", v if t in ("dict", "xref") else "<<>>")
        t, v = doc.xref_get_key(page.xref, "Resources")
    holder, prefix = (int(v.split()[0]), "") if t == "xref" else (page.xref, "Resources/")
    tx, vx = doc.xref_get_key(holder, prefix + "XObject")
    if tx == "xref":
        doc.xref_set_key(int(vx.split()[0]), name, f"{form} 0 R")
    else:
        doc.xref_set_key(holder, f"{prefix}XObject/{name}", f"{form} 0 R")

    page.wrap_contents()
    cmd = (f"q {a.a:g} {a.b:g} {a.c:g} {a.d:g} {a.e:g} {a.f:g} cm /{name} Do Q\n").encode()
    new = doc.get_new_xref()
    doc.update_object(new, "<<>>")
    doc.update_stream(new, cmd)
    contents = page.get_contents()
    doc.xref_set_key(page.xref, "Contents",
                     "[" + " ".join(f"{c} 0 R" for c in contents + [new]) + "]")


def remove_signatures(doc) -> None:
    """Flattens every signature's visible appearance into the page,
    then deletes the signature fields and signature objects."""
    sig_widgets, sig_fields = set(), set()
    for page in doc:
        annots, holder = xref_list(doc, page.xref, "Annots")
        keep = []
        for i, ax in enumerate(annots):
            try:
                if doc.xref_get_key(ax, "Subtype") == ("name", "/Widget") and is_signature(doc, ax):
                    _flatten_into_page(doc, page, ax, i)
                    sig_widgets.add(ax)
                    sig_fields.add(sig_root(doc, ax))
                    continue
            except Exception:
                pass
            keep.append(ax)
        if len(keep) != len(annots):
            set_xref_list(doc, page.xref, "Annots", holder, keep)

    cat = doc.pdf_catalog()
    if key_exists(doc, cat, "AcroForm"):
        fields, holder = xref_list(doc, cat, "AcroForm/Fields")
        keep = [f for f in fields if f not in sig_fields and not is_signature(doc, f)]
        if len(keep) != len(fields):
            if holder:
                doc.update_object(holder, "[" + " ".join(f"{r} 0 R" for r in keep) + "]")
            else:
                doc.xref_set_key(cat, "AcroForm/Fields",
                                 "[" + " ".join(f"{r} 0 R" for r in keep) + "]")

    # neutralise any leftover signature dictionaries / field objects
    for xref in range(1, doc.xref_length()):
        try:
            if doc.xref_is_stream(xref):
                continue
            if doc.xref_get_key(xref, "Type") in (("name", "/Sig"), ("name", "/DocTimeStamp")) or key_exists(doc, xref, "ByteRange"):
                doc.update_object(xref, "<<>>")
            elif xref in sig_widgets or xref in sig_fields or doc.xref_get_key(xref, "FT") == ("name", "/Sig"):
                doc.update_object(xref, "<<>>")
        except Exception:
            continue


def strip_pdf_locks(doc):
    cat = doc.pdf_catalog()

    # 1. Signatures (approval + certification): seal stays visible, signature goes
    remove_signatures(doc)

    # 2. Catalog-level locks: certification, usage rights, DSS, XFA, locked layers
    for k in CATALOG_LOCK_KEYS:
        if key_exists(doc, cat, k):
            doc.xref_set_key(cat, k, "null")
    for k in ("AcroForm/SigFlags", "AcroForm/XFA"):
        if key_exists(doc, cat, k):
            doc.xref_set_key(cat, k, "null")
    if key_exists(doc, cat, "OCProperties/D/Locked"):
        doc.xref_set_key(cat, "OCProperties/D/Locked", "null")

    # 3. Object-level locks: locked markups / stamps, read-only fields, field locks
    for xref in range(1, doc.xref_length()):
        try:
            if key_exists(doc, xref, "Lock"):
                doc.xref_set_key(xref, "Lock", "null")
            if key_exists(doc, xref, "Subtype") and key_exists(doc, xref, "Rect"):
                f = get_int(doc, xref, "F")
                if f & ANNOT_LOCK_BITS:
                    doc.xref_set_key(xref, "F", str(f & ~ANNOT_LOCK_BITS))
            if key_exists(doc, xref, "FT"):
                ff = get_int(doc, xref, "Ff")
                if ff & FIELD_READONLY_BIT:
                    doc.xref_set_key(xref, "Ff", str(ff & ~FIELD_READONLY_BIT))
        except Exception:
            continue

    # 4. PDF/A identification (makes Acrobat/Bluebeam open read-only)
    try:
        xmp = doc.get_xml_metadata() or ""
    except Exception:
        xmp = ""
    if "pdfaid:" in xmp:
        for pattern in PDFA_PATTERNS:
            xmp = re.sub(pattern, "", xmp)
        xmp = re.sub(r'\s+xmlns:pdfaid\s*=\s*"[^"]*"', "", xmp)
        doc.set_xml_metadata(xmp)


def extract_portfolio(doc, path: Path) -> list:
    """Saves every PDF inside a portfolio to '<name>_files' next to it."""
    out_dir = path.with_name(path.stem + "_files")
    out_dir.mkdir(exist_ok=True)
    extracted = []
    for i in range(doc.embfile_count()):
        try:
            info = doc.embfile_info(i)
            fname = Path(info.get("ufilename") or info.get("filename") or f"file_{i}.pdf").name
            data = doc.embfile_get(i)
        except Exception:
            continue
        target = out_dir / fname
        target.write_bytes(data)
        if target.suffix.lower() == ".pdf":
            extracted.append(target)
    return extracted


def save_clean(doc, path: Path):
    """Full rewrite (no incremental history), verified, then replaces the original."""
    fd, tmp_name = tempfile.mkstemp(suffix=".pdf", dir=path.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        doc.save(tmp, encryption=pymupdf.PDF_ENCRYPT_NONE, garbage=4, deflate=True,
                 incremental=False)
    except Exception:
        tmp.unlink(missing_ok=True)
        return "cannot save"
    finally:
        doc.close()
    try:
        check = pymupdf.open(tmp)
        left = find_locks(check)
        ok = check.page_count > 0 and not left
        check.close()
    except Exception:
        ok, left = False, []
    if not ok:
        tmp.unlink(missing_ok=True)
        return "could not remove: " + ", ".join(left) if left else "lock could not be removed"
    try:
        os.replace(tmp, path)
    except PermissionError:
        tmp.unlink(missing_ok=True)
        return "file is open, close it and retry"
    except OSError:
        tmp.unlink(missing_ok=True)
        return "cannot replace file"
    return ""


def unlock(path: Path):
    """Returns (status, detail, extra pdfs).
    status: unlocked | clean | password | portfolio | error"""
    file_changed = clear_file_locks(path)
    try:
        doc = pymupdf.open(path)
    except Exception:
        return "error", "cannot open", []
    if doc.needs_pass and not doc.authenticate(""):
        doc.close()
        return "password", "", []
    if is_portfolio(doc):
        extracted = extract_portfolio(doc, path)
        doc.close()
        return "portfolio", f"{len(extracted)} PDF(s) extracted to {path.stem}_files", extracted
    locks = find_locks(doc)
    if not locks:
        doc.close()
        return ("unlocked" if file_changed else "clean"), "", []
    try:
        strip_pdf_locks(doc)
    except Exception as exc:
        doc.close()
        return "error", f"cannot strip locks ({exc})", []
    err = save_clean(doc, path)
    if err:
        return "error", err, []
    return "unlocked", ", ".join(locks), []


# ---------------------------------------------------------------------------
# Web-app entry point
# ---------------------------------------------------------------------------
def _safe_name(name: str) -> str:
    name = Path(str(name).replace("\\", "/")).name or "document.pdf"
    return name if name.lower().endswith(".pdf") else name + ".pdf"


def _unique(label: str, used: set) -> str:
    if label not in used:
        used.add(label)
        return label
    p = Path(label)
    n = 2
    while True:
        cand = str(p.with_name(f"{p.stem} ({n}){p.suffix}"))
        if cand not in used:
            used.add(cand)
            return cand
        n += 1


def unlock_many(files):
    """files: list of (filename, bytes).
    Returns (results, outputs):
      results = list of (label, status, detail)   status: unlocked | clean | password | portfolio | error
      outputs = dict {label: pdf bytes} for every file that is now ready to use."""
    results, outputs, used = [], {}, set()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        queue = []
        for i, (name, data) in enumerate(files):
            folder = tmp / f"{i:03d}"
            folder.mkdir()
            safe = _safe_name(name)
            path = folder / safe
            path.write_bytes(data)
            queue.append((path, safe))
        while queue:
            path, label = queue.pop(0)
            status, msg, extra = unlock(path)
            results.append((label, status, msg))
            if status in ("unlocked", "clean"):
                outputs[_unique(label, used)] = path.read_bytes()
            elif status == "portfolio":
                stem = Path(label).stem
                queue[0:0] = [(e, f"{stem}_files/{e.name}") for e in extra]
    return results, outputs


def zip_outputs(outputs: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for label, data in outputs.items():
            zf.writestr(label, data)
    return buf.getvalue()
