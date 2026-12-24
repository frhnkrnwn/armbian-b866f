#!/usr/bin/env python3
"""Generate varian B866V2FA dari script B866F (sumber tunggal di scripts/).

Transformasi berbasis AST (audit Gemini MV-H02): fungsi yang diganti/
dihapus/disisipi dan blok guard yang dibalik semuanya dilokalisasi
lewat node AST dengan validasi tepat-satu, bukan regex teks yang bisa
salah cakup menghapus bagian lain. Rename label hanya menyentuh node
Name/FunctionDef, argumen literal _identity_conflict, dan literal string.

Guard eksklusif fail-closed:
- Identitas: box=b866v2fa tepat satu WAJIB, model DT wajib terbaca ASCII,
  compatible amlogic,s4 eksak dalam whitelist ketat, dan DT positif unit
  eksak b866v2fa ATAU DT generic ap201/t95w2 murni tanpa token board
  asing, tanpa simbol suffix (+/-/._ gantung), dan tanpa kontradiksi silang.
- Unit berpemisah/bersuffix (b866-v2fa, b866v2fa-pro, b866v2fa+, b866-v2,
  b866f-*) serta board S4 asing ber-fallback ap201 (tanixw2, vontarw2,
  h96maxw2, x96miniw2, aq222, kvim1s) ditolak fail-closed.
- DT generic tidak membuktikan board fisik (residual dicatat); penangkal
  eMMC tetap root-USB + cmdline bootloader + eMMC-unmounted/bebas holder.
- B866F/model asing di compat/model ditolak walau box mengaku V2FA.
Installer Didik b866f-install.py TETAP dilarang di V2FA, tidak ikut varian.
Regenerasi atomik all-or-nothing via dir_fd O_NOFOLLOW + rollback isi & mode.
"""
import ast
import os
import pathlib
import secrets
import stat
import sys

# JANGAN gunakan Path.resolve() agar komponen symlink pada path repo/varian
# tidak di-kanonikalisasi sebelum _open_dir_nofollow menolaknya dengan O_NOFOLLOW.
_SELF_ABSPATH = os.path.abspath(__file__)
OUT = pathlib.Path(os.path.dirname(_SELF_ABSPATH))
ROOT = OUT.parent.parent
FILES = ["swadaya_server.py", "swadaya_config.py", "swadaya_extras.py"]

EXACT_DEF = '''def _is_b866v2fa(*texts):
    """True hanya unit eksak b866v2fa (berpemisah/bersuffix/parsial bukan bukti)."""
    if any(_has_malformed_identity_punct(t) for t in texts if isinstance(t, str)):
        return False
    return "b866v2fa" in _identity_tokens(*texts)
'''

HELPER = r'''
def _active_box():
    """Nilai box= aktif; "__conflict__" bila boot.config malformed/konflik."""
    value, malformed = _boot_config_box()
    return "__conflict__" if malformed else value

def _is_b866f_only(*texts):
    """True bila unit identitas eksak menunjuk B866F (bukan B866V2FA)."""
    if any(_has_malformed_identity_punct(t) for t in texts if isinstance(t, str)):
        return False
    return "b866f" in _identity_tokens(*texts)

_V2FA_EXPLICIT_COMPAT = frozenset({
    "zte,b866v2fa", "b866v2fa", "amlogic,s905y4",
    "amlogic,ap201", "amlogic,ap222", "amlogic,s4",
})
_V2FA_EXPLICIT_MODEL = frozenset({
    "zte", "b866v2fa", "stb", "s905y4", "amlogic", "meson", "s4",
})

def _v2fa_identity_ok(compat, model):
    """(ok, pesan): guard eksklusif fail-closed, sumber tidak boleh konflik."""
    if not isinstance(compat, str) or not isinstance(model, str):
        return False, "Fail-closed: tipe device-tree tidak valid; ditolak."
    box = _active_box()
    if box == "__conflict__":
        return False, "Fail-closed: boot.config malformed/konflik box=; ditolak."
    if box != "b866v2fa":
        return False, "Fail-closed: box aktif bukan b866v2fa (" + box + "); script khusus B866V2FA ditolak."
    if not model.strip() or not compat.strip():
        return False, "Fail-closed: compatible/model device-tree kosong; ditolak."
    if any((ord(c) < 32 and c not in "\t\n\r ") or ord(c) >= 127
           for c in (compat + " " + model)):
        return False, "Fail-closed: device-tree memuat byte non-ASCII/kontrol; ditolak."
    if _has_malformed_identity_punct(compat) or _has_malformed_identity_punct(model):
        return False, "Fail-closed: device-tree memuat simbol suffix/pemisah gantung; ditolak."
    entries = compat.split()
    entry_set = set(entries)
    if "amlogic,s4" not in entry_set:
        return False, "Fail-closed: compatible bukan amlogic,s4 eksak; ditolak."
    if _identity_conflict("b866v2fa", compat, model):
        return False, "Fail-closed: terdeteksi B866F/model asing/parsial/berpemisah; script khusus B866V2FA ditolak."
    if ("amlogic,ap201" in entry_set
            and bool(entry_set & {"amlogic,ap222", "t95w2"})):
        return False, "Fail-closed: compatible kontradiktif ap201 vs ap222/t95w2; ditolak."
    model_toks = _identity_tokens(model)
    toks = _identity_tokens(compat, model)
    if not model_toks:
        return False, "Fail-closed: token model device-tree kosong; ditolak."
    if "b866v2fa" in toks:
        if "t95w2" in toks:
            return False, "Fail-closed: model b866v2fa kontradiktif dengan t95w2; ditolak."
        if entry_set <= _V2FA_EXPLICIT_COMPAT and set(model_toks) <= _V2FA_EXPLICIT_MODEL:
            return True, "OK"
        return False, "Fail-closed: token compatible/model di luar whitelist B866V2FA; ditolak."
    if ("amlogic,ap201" in entry_set
            and entry_set <= _GENERIC_AP201_COMPAT
            and set(model_toks) <= _GENERIC_AP201_MODEL):
        return True, "OK"
    if (bool(entry_set & {"amlogic,ap222", "t95w2"})
            and entry_set <= _GENERIC_T95_COMPAT
            and set(model_toks) <= _GENERIC_T95_MODEL):
        return True, "OK"
    return False, "Fail-closed: identitas DT tidak cocok whitelist box b866v2fa; ditolak."

'''

# Baris sisa token b866f yang memang sah di varian (hanya penolakan/larangan).
RESIDUAL_OK = (
    "b866f-install.py",
    "def _is_b866f_only(",
    "identitas B866F",
    "terdeteksi B866F",
    "menunjuk B866F",
    "tolak B866F",
    '"b866f" in _identity_tokens',
    "b866f-*",
    "B866F/model",
    "zte,b866f",
    "b866f-pro",
    "eksak b866f",
)

_LABELS = [
    ("ZTE B866F v1.1", "ZTE B866V2FA-V3"), ("ZTE B866F", "ZTE B866V2FA"),
    ("ZT-B866F", "ZT-B866V2FA"), ("STB B866F", "STB B866V2FA"),
    ("(B866F)", "(B866V2FA)"), ("di B866F", "di B866V2FA"),
    ("thermal B866F", "thermal B866V2FA"),
    ("buat B866F", "buat B866V2FA"), ("khusus B866F", "khusus B866V2FA"),
]


def _open_dir_nofollow(path):
    apath = os.path.abspath(os.fspath(path))
    dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if (os.fstat(dfd).st_mode & 0o1002) == 0o002:
            raise OSError("direktori root / world-writable tanpa sticky ditolak")
        for part in apath.split("/"):
            if not part:
                continue
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
            ist = os.fstat(dfd)
            if (ist.st_mode & 0o1002) == 0o002:
                raise OSError(f"direktori ancestor world-writable tanpa sticky ditolak: {apath}")
        st = os.fstat(dfd)
        if st.st_mode & 0o002:
            raise OSError(f"direktori world-writable ditolak: {apath}")
    except OSError:
        os.close(dfd)
        raise
    return dfd


def _read_regular_at(dfd, name, max_bytes=4 * 1024 * 1024):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise OSError(f"{name}: bukan file reguler valid")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"{name}: ukuran melebihi batas")
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd)


def _write_atomic_at(dfd, name, data, mode):
    fd = None
    tmp = None
    for _ in range(20):
        cand = f".{name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dfd)
            tmp = cand
            break
        except FileExistsError:
            continue
    if fd is None:
        raise OSError(f"{name}: gagal alokasi file sementara")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{name}: temp bukan file reguler")
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        try:
            dst_st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if not stat.S_ISREG(dst_st.st_mode):
                raise OSError(f"{name}: tujuan bukan file reguler (symlink/dir)")
        except FileNotFoundError:
            pass
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        got, _ = _read_regular_at(dfd, name, max_bytes=max(len(data) + 1, 1024))
        if got != data:
            raise OSError(f"{name}: verifikasi baca-balik gagal")
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass


def _line_starts(data):
    starts = [0]
    for i, b in enumerate(data):
        if b == 0x0A:
            starts.append(i + 1)
    return starts


def _apply_edits(src, edits, name):
    """edits: (start,end,replacement) offset byte; wajib tidak tumpang tindih."""
    data = src.encode("utf-8")
    edits = sorted(edits, key=lambda e: e[0])
    for (_s1, e1, _), (s2, _e2, _) in zip(edits, edits[1:]):
        if s2 < e1:
            raise SystemExit(f"{name}: edit AST tumpang tindih, batal")
    out = bytearray()
    pos = 0
    for start, end, repl in edits:
        out += data[pos:start]
        out += repl.encode("utf-8")
        pos = end
    out += data[pos:]
    return out.decode("utf-8")


def _func_span(starts, data_len, node, name):
    if getattr(node, "decorator_list", None):
        raise SystemExit(f"{name}: fungsi target {node.name} berdekorator tidak didukung, batal")
    first_line = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
    start = starts[first_line - 1]
    end = starts[node.end_lineno] if node.end_lineno < len(starts) else data_len
    return start, end


def _top_funcs(tree):
    funcs = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.setdefault(node.name, []).append(node)
    return funcs


def _one_func(funcs, fname, name):
    hits = funcs.get(fname, [])
    if len(hits) != 1:
        raise SystemExit(f"{name}: fungsi {fname} ketemu {len(hits)}x, wajib 1x, batal")
    return hits[0]


def _structural_edits(name, src):
    tree = ast.parse(src)
    data = src.encode("utf-8")
    starts = _line_starts(data)
    funcs = _top_funcs(tree)
    edits = []
    # 1) _is_b866v2fa longgar -> definisi eksak.
    node = _one_func(funcs, "_is_b866v2fa", name)
    s, e = _func_span(starts, len(data), node, name)
    edits.append((s, e, EXACT_DEF))
    # 2) Sisipkan HELPER sesudah _boot_config_text.
    node = _one_func(funcs, "_boot_config_text", name)
    _s, e = _func_span(starts, len(data), node, name)
    edits.append((e, e, HELPER))
    # 3) Hapus helper identitas B866F total dari varian.
    node = _one_func(funcs, "_b866f_identity_ok", name)
    s, e = _func_span(starts, len(data), node, name)
    edits.append((s, e, ""))
    # 4) Balik blok guard: 4 statement berurutan di badan fungsi guard.
    guard_edits = []
    for _fname, nodes in funcs.items():
        for fn in nodes:
            body = fn.body
            for i in range(len(body) - 3):
                a, b, c, d = body[i:i + 4]
                def _assigns(stmt, var):
                    return (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                            and isinstance(stmt.targets[0], ast.Tuple)
                            and [getattr(t, "id", "") for t in stmt.targets[0].elts]
                            == [var, "_box_bad" if var == "_box" else "_msg_id"])
                def _calls(stmt, callee):
                    return any(isinstance(n, ast.Call)
                               and isinstance(n.func, ast.Name)
                               and n.func.id == callee for n in ast.walk(stmt))
                _defined = {arg.arg for arg in
                            list(fn.args.args) + list(fn.args.kwonlyargs)}
                for _prev in body[:i]:
                    for _n in ast.walk(_prev):
                        if isinstance(_n, ast.Name) and isinstance(_n.ctx, ast.Store):
                            _defined.add(_n.id)
                if (_assigns(a, "_box") and _calls(a, "_boot_config_box")
                        and {"compat", "model"} <= _defined
                        and isinstance(b, ast.If)
                        and isinstance(b.test, ast.Name) and b.test.id == "_box_bad"
                        and _assigns(c, "_ok_id") and _calls(c, "_b866f_identity_ok")
                        and isinstance(d, ast.If)):
                    indent = " " * a.col_offset
                    repl = (f"{indent}_ok_id, _msg_id = _v2fa_identity_ok(compat, model)\n"
                            f"{indent}if not _ok_id:\n"
                            f"{indent}    return False, _msg_id\n")
                    guard_edits.append((starts[a.lineno - 1],
                                        starts[d.end_lineno]
                                        if d.end_lineno < len(starts) else len(data),
                                        repl))
    if len(guard_edits) != 1:
        raise SystemExit(f"{name}: blok guard B866F ketemu {len(guard_edits)}x, wajib 1x, batal")
    edits.extend(guard_edits)
    return _apply_edits(src, edits, name)


def _label_edits(name, src):
    """Rename node Name/FunctionDef, arg0 _identity_conflict, + literal string."""
    tree = ast.parse(src)
    data = src.encode("utf-8")
    starts = _line_starts(data)

    def span(node):
        return (starts[node.lineno - 1] + node.col_offset,
                starts[node.end_lineno - 1] + node.end_col_offset)

    conflict_arg_nodes = set()
    joined_children = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_identity_conflict"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "b866f"):
            conflict_arg_nodes.add(node.args[0])
        elif isinstance(node, ast.JoinedStr) and sys.version_info < (3, 12):
            for val in node.values:
                if isinstance(val, ast.Constant):
                    joined_children.add(val)

    edits = []
    for node in ast.walk(tree):
        if node in conflict_arg_nodes:
            s, e = span(node)
            edits.append((s, e, '"b866v2fa"'))
        elif isinstance(node, ast.Name) and node.id == "verify_b866f_usb_guard":
            s, e = span(node)
            edits.append((s, e, "verify_b866v2fa_usb_guard"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name == "verify_b866f_usb_guard":
            line_start = starts[node.lineno - 1]
            line = data[line_start:starts[node.lineno]].decode("utf-8")
            idx = line.index("verify_b866f_usb_guard")
            edits.append((line_start + len(line[:idx].encode("utf-8")),
                          line_start + len(line[:idx].encode("utf-8"))
                          + len("verify_b866f_usb_guard"),
                          "verify_b866v2fa_usb_guard"))
        elif isinstance(node, ast.JoinedStr) and sys.version_info < (3, 12):
            seg = ast.get_source_segment(src, node)
            if seg is None:
                continue
            new = seg
            for old, repl in _LABELS:
                new = new.replace(old, repl)
            if new != seg:
                s, e = span(node)
                edits.append((s, e, new))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node in joined_children:
                continue
            seg = ast.get_source_segment(src, node)
            if seg is None:
                continue
            new = seg
            for old, repl in _LABELS:
                new = new.replace(old, repl)
            if new != seg:
                s, e = span(node)
                edits.append((s, e, new))
    guard_names = ("verify_b866f_usb_guard", "_verify_board_and_usb")
    guard_defs = [n for n in ast.walk(tree)
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and n.name in guard_names]
    guard_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Name)
                   and n.func.id in guard_names]
    if len(guard_defs) != 1 or not guard_calls:
        raise SystemExit(f"{name}: fungsi guard tidak terdefinisi/dipanggil, batal")
    return _apply_edits(src, edits, name)


def transform(name, src):
    if "VARIAN B866V2FA" in src:
        raise SystemExit(f"{name}: sumber sudah varian, transformasi ganda ditolak")
    if not src.startswith("#!/usr/bin/env python3\n"):
        raise SystemExit(f"{name}: shebang tidak ketemu, transformasi batal")
    src = src.replace(
        "#!/usr/bin/env python3\n",
        "#!/usr/bin/env python3\n"
        "# VARIAN B866V2FA (generate: scripts/b866v2fa/make_variant.py) - guard khusus B866V2FA.\n"
        "# DILARANG pakai b866f-install.py Didik di box ini. Audit ulang tiga file tetap wajib, jangan klaim aman.\n",
        1,
    )
    src = _structural_edits(name, src)
    src = _label_edits(name, src)
    tree = ast.parse(src)
    funcs = _top_funcs(tree)
    _one_func(funcs, "_v2fa_identity_ok", name)
    _one_func(funcs, "_is_b866v2fa", name)
    _one_func(funcs, "_active_box", name)
    _one_func(funcs, "_is_b866f_only", name)
    _dupes = sorted(k for k, v in funcs.items() if len(v) > 1)
    if _dupes:
        raise SystemExit(f"{name}: definisi fungsi ganda {_dupes}, batal")
    if "_b866f_identity_ok" in funcs:
        raise SystemExit(f"{name}: helper B866F masih sisa, batal")
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Name)
             and n.func.id in ("_v2fa_identity_ok", "_b866f_identity_ok")]
    if len(calls) != 1 or calls[0].func.id != "_v2fa_identity_ok":
        raise SystemExit(f"{name}: panggilan guard identitas bukan tepat 1x V2FA, batal")
    bad_conflict_calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_identity_conflict"
        and n.args
        and isinstance(n.args[0], ast.Constant)
        and n.args[0].value == "b866f"
    ]
    if bad_conflict_calls:
        raise SystemExit(f"{name}: panggilan _identity_conflict('b866f', ...) masih sisa, batal")
    if "terdeteksi B866V2FA" in src or r"\\t\\n" in src:
        raise SystemExit(f"{name}: artefak guard/escape rusak masih sisa, batal")
    bad = [ln.strip() for ln in src.splitlines()
           if "b866f" in ln.lower() and not any(ok in ln for ok in RESIDUAL_OK)]
    if bad:
        raise SystemExit(f"{name}: token B866F sisa tak terdaftar: {bad[:5]}, batal")
    compile(src, name, "exec")
    return src


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv not in ([], ["--check"]):
        print("Penggunaan: make_variant.py [--check]", file=sys.stderr)
        return 2
    try:
        src_dfd = _open_dir_nofollow(ROOT / "scripts")
    except OSError as e:
        raise SystemExit(f"direktori sumber tidak valid/symlink: {e}") from None
    try:
        out_dfd = _open_dir_nofollow(OUT)
    except OSError as e:
        os.close(src_dfd)
        raise SystemExit(f"direktori varian tidak valid/symlink: {e}") from None
    try:
        if argv == ["--check"]:
            for name in FILES:
                try:
                    raw_src, _ = _read_regular_at(src_dfd, name)
                    src_text = raw_src.decode("utf-8")
                except (OSError, UnicodeDecodeError) as e:
                    raise SystemExit(f"{name}: sumber tidak valid ({e}), batal") from None
                generated = transform(name, src_text)
                try:
                    raw_dst, _ = _read_regular_at(out_dfd, name)
                    dst_text = raw_dst.decode("utf-8")
                except (OSError, UnicodeDecodeError) as e:
                    raise SystemExit(f"{name}: varian di disk hilang/symlink/rusak ({e}), drift") from None
                if dst_text != generated:
                    raise SystemExit(
                        f"{name}: varian di disk DRIFT dari hasil generate; "
                        "regenerasi wajib sebelum rilis")
            print("CHECK OK - transform valid dan varian di disk identik, tidak ada file ditulis.")
            return 0

        outputs = {}
        for name in FILES:
            try:
                raw_src, _ = _read_regular_at(src_dfd, name)
                src_text = raw_src.decode("utf-8")
            except (OSError, UnicodeDecodeError) as e:
                raise SystemExit(f"{name}: sumber tidak valid ({e}), batal") from None
            outputs[name] = transform(name, src_text).encode("utf-8")

        originals = {}
        staged = {}
        try:
            for name in FILES:
                try:
                    dst_st = os.stat(name, dir_fd=out_dfd, follow_symlinks=False)
                except FileNotFoundError:
                    originals[name] = (None, 0o755)
                else:
                    if not stat.S_ISREG(dst_st.st_mode):
                        raise SystemExit(f"{name}: tujuan symlink/bukan file reguler, anti-timpa, batal")
                    orig_bytes, orig_mode = _read_regular_at(out_dfd, name)
                    originals[name] = (orig_bytes, orig_mode)
                fd = None
                tmp = None
                for _ in range(20):
                    cand = f".{name}.{secrets.token_hex(8)}.tmp"
                    try:
                        fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                     | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     originals[name][1], dir_fd=out_dfd)
                        tmp = cand
                        break
                    except FileExistsError:
                        continue
                if fd is None:
                    raise SystemExit(f"{name}: gagal membuat file staging unik")
                staged[name] = tmp
                with os.fdopen(fd, "wb") as f:
                    f.write(outputs[name])
                    f.flush()
                    os.fchmod(f.fileno(), originals[name][1])
                    os.fsync(f.fileno())

            replaced = []
            try:
                for name in FILES:
                    try:
                        dst_st = os.stat(name, dir_fd=out_dfd, follow_symlinks=False)
                        if not stat.S_ISREG(dst_st.st_mode):
                            raise OSError(f"{name}: tujuan berubah jadi non-reguler/symlink")
                    except FileNotFoundError:
                        pass
                    os.replace(staged[name], name, src_dir_fd=out_dfd, dst_dir_fd=out_dfd)
                    del staged[name]
                    replaced.append(name)
                    got, _ = _read_regular_at(out_dfd, name)
                    if got != outputs[name]:
                        raise OSError(f"{name}: baca-balik hasil replace tidak cocok")
            except BaseException:
                _rollback_errors = []
                for name in replaced:
                    data, mode = originals[name]
                    try:
                        if data is None:
                            os.unlink(name, dir_fd=out_dfd)
                        else:
                            _write_atomic_at(out_dfd, name, data, mode)
                    except BaseException as _rb_exc:  # noqa: BLE001
                        _rollback_errors.append(f"{name}: {_rb_exc!r}")
                try:
                    os.fsync(out_dfd)
                except OSError:
                    pass
                if _rollback_errors:
                    raise SystemExit(
                        "regenerasi gagal DAN rollback tidak utuh "
                        f"({'; '.join(_rollback_errors)}); varian campuran, "
                        "jangan rilis") from None
                raise
        finally:
            for tmp in list(staged.values()):
                try:
                    os.unlink(tmp, dir_fd=out_dfd)
                except OSError:
                    pass
        os.fsync(out_dfd)
    finally:
        os.close(out_dfd)
        os.close(src_dfd)

    for name in FILES:
        nlines = len(outputs[name].decode("utf-8").splitlines())
        print(f"{name}: {nlines} baris -> scripts/b866v2fa/{name}")
    print("OK - audit ulang tiga file tetap wajib, jangan klaim aman.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
