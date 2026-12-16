#!/usr/bin/env python3
import json, struct, zlib, zipfile, binascii, os, sys

SRC = "generated.zip"
OUT = "generated-fixed.zip"
REPORT = "rebuild-report.txt"

def extract_entry(fp, info):
    fp.seek(info.header_offset)
    h = fp.read(30)
    if len(h) != 30:
        raise ValueError("short local header")
    sig, ver, flag, method, mt, md, crc_local, csize_local, usize_local, nlen, elen = struct.unpack("<IHHHHHIIIHH", h)
    if sig != 0x04034B50:
        raise ValueError("invalid local header signature")
    if flag & 1:
        raise ValueError("encrypted entry unsupported")
    fp.seek(info.header_offset + 30 + nlen + elen)
    compressed = fp.read(info.compress_size)
    if len(compressed) != info.compress_size:
        raise ValueError("truncated compressed payload")
    if info.compress_type == zipfile.ZIP_STORED:
        data = compressed
    elif info.compress_type == zipfile.ZIP_DEFLATED:
        data = zlib.decompress(compressed, -15)
    else:
        raise ValueError("unsupported compression method %s" % info.compress_type)
    actual = binascii.crc32(data) & 0xffffffff
    # Some generated.zip archives have zeroed CRC values in the central directory.
    # The compressed stream still decompresses correctly, so trust the computed CRC
    # when the stored value is zero; the output ZIP writer will store a fresh CRC.
    if info.CRC != 0 and actual != info.CRC:
        raise ValueError("CRC mismatch expected=%08x actual=%08x" % (info.CRC, actual))
    return data

def main():
    if not os.path.isfile(SRC):
        raise SystemExit("Missing generated.zip")
    good, bad = [], []
    with zipfile.ZipFile(SRC, "r") as zin, open(SRC, "rb") as raw:
        with zipfile.ZipFile(OUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
            for info in zin.infolist():
                name = info.filename
                if info.is_dir():
                    zout.writestr(name, b"")
                    continue
                try:
                    data = extract_entry(raw, info)
                    if name == "pack.mcmeta":
                        meta = json.loads(data.decode("utf-8-sig"))
                        pack = meta.setdefault("pack", {})
                        pack["pack_format"] = 75
                        pack["min_format"] = [75, 0]
                        pack["max_format"] = [75, 0]
                        pack["supported_formats"] = [75, 75]
                        data = (json.dumps(meta, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                    zout.writestr(name, data)
                    good.append(name)
                except Exception as e:
                    bad.append((name, str(e)))
    with open(REPORT, "w", encoding="utf-8") as f:
        f.write("Rebuild source: generated.zip\n")
        f.write("Entries recovered: %d\n" % len(good))
        f.write("Entries skipped: %d\n\n" % len(bad))
        for name, err in bad:
            f.write("SKIPPED: %s | %s\n" % (name, err))
    with zipfile.ZipFile(OUT) as z:
        corrupt = z.testzip()
        if corrupt:
            raise SystemExit("Output ZIP CRC test failed at: " + corrupt)
    print("Recovered:", len(good))
    print("Skipped:", len(bad))
    print("Output:", OUT, os.path.getsize(OUT), "bytes")
    print("ZIP CRC test: PASS")
    print("Report:", REPORT)
    if bad:
        print("WARNING: Some source entries could not be recovered; see report.")
if __name__ == "__main__":
    main()
