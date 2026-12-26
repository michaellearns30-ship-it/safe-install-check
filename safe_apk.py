"""Built-in APK helpers for Safe Install Check.

Python 3 standard library only. Two jobs:
1. Read AndroidManifest.xml from an APK. It is binary XML (AXML).
2. Read the APK Signing Block for v2/v3 scheme info and the signer cert.

If the data cannot be read, raise APKParseError. Do not guess.
"""

import hashlib
import struct
import zipfile

# ---------- Binary XML (AXML) ----------

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_RESOURCE_MAP = 0x0180
RES_XML_START_ELEMENT = 0x0102

# Android framework attribute resource IDs
ATTR_VERSION_CODE = 0x0101021B
ATTR_VERSION_NAME = 0x0101021C
ATTR_MIN_SDK = 0x0101020C
ATTR_TARGET_SDK = 0x01010270
ATTR_DEBUGGABLE = 0x0101000F
ATTR_ALLOW_BACKUP = 0x01010280
ATTR_USES_CLEARTEXT = 0x010104EC
ATTR_EXPORTED = 0x01010010
ATTR_NAME = 0x01010003

COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver", "provider"}
PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23"}


class APKParseError(Exception):
    pass


def _u16(data, off):
    if off + 2 > len(data):
        raise APKParseError("short read at %d" % off)
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    if off + 4 > len(data):
        raise APKParseError("short read at %d" % off)
    return struct.unpack_from("<I", data, off)[0]


def _read_string_pool(data, start, end):
    header_size = _u16(data, start + 2)
    chunk_size = _u32(data, start + 4)
    if chunk_size < header_size or start + chunk_size > end:
        raise APKParseError("bad string pool size")
    string_count = _u32(data, start + 8)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    is_utf8 = bool(flags & 0x100)
    offsets_at = start + header_size
    pool_start = start + strings_start
    if offsets_at + string_count * 4 > end or pool_start > end:
        raise APKParseError("bad string pool bounds")
    strings = []
    for i in range(string_count):
        off = _u32(data, offsets_at + i * 4)
        p = pool_start + off
        if p >= end:
            strings.append("")
            continue
        if is_utf8:
            # UTF-16 length, then UTF-8 byte length, both variable length.
            n = data[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]
                p += 1
            n = data[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]
                p += 1
            raw = data[p:p + n]
            strings.append(raw.decode("utf-8", errors="ignore"))
        else:
            p &= ~1
            n = _u16(data, p)
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | _u16(data, p)
                p += 2
            raw = data[p:p + n * 2]
            strings.append(raw.decode("utf-16-le", errors="ignore"))
    return strings


def parse_manifest_bytes(data):
    """Parse binary AndroidManifest.xml bytes into a dict."""
    if len(data) < 8:
        raise APKParseError("file too short")
    if _u16(data, 0) != RES_XML:
        raise APKParseError("not binary XML (chunk type 0x%04x)" % _u16(data, 0))
    header_size = _u16(data, 2)
    total = _u32(data, 4)
    if header_size < 8 or total > len(data):
        raise APKParseError("bad XML header")
    end = total

    strings = None
    res_map = []
    result = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
        "debuggable": None,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "exported_count": 0,
        "elements_started": 0,
    }
    seen_manifest = False

    pos = header_size
    while pos + 8 <= end:
        ctype = _u16(data, pos)
        chsize = _u16(data, pos + 2)
        csize = _u32(data, pos + 4)
        if csize < 8 or pos + csize > end:
            raise APKParseError("bad chunk size at %d" % pos)
        if ctype == RES_STRING_POOL:
            strings = _read_string_pool(data, pos, end)
        elif ctype == RES_XML_RESOURCE_MAP:
            count = (csize - chsize) // 4
            res_map = [_u32(data, pos + chsize + i * 4) for i in range(count)]
        elif ctype == RES_XML_START_ELEMENT:
            if strings is None:
                raise APKParseError("element before string pool")
            # ResXMLTree_node is 16 bytes, attrExt starts there.
            elem = pos + 16
            name_idx = _u32(data, elem + 4)
            if name_idx >= len(strings):
                raise APKParseError("bad element name index")
            tag = strings[name_idx]
            attr_start = _u16(data, elem + 8)
            attr_size = _u16(data, elem + 10)
            attr_count = _u16(data, elem + 12)
            if attr_size < 20:
                raise APKParseError("bad attribute size %d" % attr_size)
            attrs_at = elem + attr_start
            attrs = {}
            for i in range(attr_count):
                a = attrs_at + i * attr_size
                if a + 20 > pos + csize:
                    raise APKParseError("attribute past chunk end")
                a_ns = _u32(data, a)
                a_name_idx = _u32(data, a + 4)
                a_raw = _u32(data, a + 8)
                a_type = data[a + 15]
                a_data = _u32(data, a + 16)
                if a_name_idx >= len(strings):
                    raise APKParseError("bad attribute name index")
                a_name = strings[a_name_idx]
                res_id = res_map[a_name_idx] if a_name_idx < len(res_map) else 0
                if a_type == 0x03:  # string
                    value = strings[a_data] if a_data < len(strings) else ""
                elif a_type == 0x12:  # boolean
                    value = a_data != 0
                elif a_type in (0x10, 0x11):  # int dec / hex
                    value = a_data
                elif a_type == 0x01:  # reference
                    value = "@0x%08x" % a_data
                else:
                    if a_raw != 0xFFFFFFFF and a_raw < len(strings):
                        value = strings[a_raw]
                    else:
                        value = a_data
                attrs[a_name] = (res_id, value)

            def get_attr(res_id, name):
                for attr_name, (rid, value) in attrs.items():
                    if rid == res_id or (rid == 0 and attr_name == name):
                        return value
                return None

            result["elements_started"] += 1
            if tag == "manifest":
                seen_manifest = True
                result["package"] = get_attr(0, "package")
                result["version_code"] = get_attr(ATTR_VERSION_CODE, "versionCode")
                result["version_name"] = get_attr(ATTR_VERSION_NAME, "versionName")
            elif tag == "uses-sdk":
                result["min_sdk"] = get_attr(ATTR_MIN_SDK, "minSdkVersion")
                result["target_sdk"] = get_attr(ATTR_TARGET_SDK, "targetSdkVersion")
            elif tag in PERMISSION_TAGS:
                perm = get_attr(ATTR_NAME, "name")
                if isinstance(perm, str) and perm:
                    result["permissions"].append(perm)
            elif tag == "application":
                debuggable = get_attr(ATTR_DEBUGGABLE, "debuggable")
                allow_backup = get_attr(ATTR_ALLOW_BACKUP, "allowBackup")
                cleartext = get_attr(ATTR_USES_CLEARTEXT, "usesCleartextTraffic")
                if isinstance(debuggable, bool):
                    result["debuggable"] = debuggable
                if isinstance(allow_backup, bool):
                    result["allow_backup"] = allow_backup
                if isinstance(cleartext, bool):
                    result["uses_cleartext_traffic"] = cleartext
            elif tag in COMPONENT_TAGS:
                exported = get_attr(ATTR_EXPORTED, "exported")
                if exported is True:
                    result["exported_count"] += 1
        pos += csize

    if strings is None:
        raise APKParseError("no string pool found")
    if not seen_manifest or result["elements_started"] == 0:
        raise APKParseError("no <manifest> element found")
    return result


def read_manifest(apk_path):
    """Read and parse AndroidManifest.xml from an APK file."""
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            data = z.read("AndroidManifest.xml")
    except KeyError:
        raise APKParseError("AndroidManifest.xml not found in APK")
    except Exception as e:
        raise APKParseError("cannot read APK: %s" % e)
    return parse_manifest_bytes(data)


# ---------- APK Signing Block ----------

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
V31_BLOCK_ID = 0x1B93AD61
EOCD_SIG = b"PK\x05\x06"


def _find_eocd(data):
    pos = data.rfind(EOCD_SIG)
    if pos < 0:
        raise APKParseError("end of central directory not found")
    return pos


def _read_apk_sig_block(apk_path):
    with open(apk_path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        if size < 22:
            raise APKParseError("file too small")
        tail_len = min(size, 65557)
        f.seek(size - tail_len)
        tail = f.read(tail_len)
        eocd_pos = _find_eocd(tail)
        eocd = tail[eocd_pos:]
        if len(eocd) < 22:
            raise APKParseError("short EOCD")
        cd_offset = struct.unpack_from("<I", eocd, 16)[0]
        if cd_offset < 24 or cd_offset > size:
            raise APKParseError("bad central directory offset")
        f.seek(cd_offset - 24)
        footer = f.read(24)
        if len(footer) != 24 or footer[8:] != SIG_BLOCK_MAGIC:
            return None
        footer_size = struct.unpack_from("<Q", footer, 0)[0]
        block_size = footer_size + 8
        if block_size > cd_offset or block_size < 32:
            raise APKParseError("bad signing block size")
        block_start = cd_offset - block_size
        f.seek(block_start)
        block = f.read(block_size)
        if len(block) != block_size:
            raise APKParseError("short signing block")
        head_size = struct.unpack_from("<Q", block, 0)[0]
        if head_size != footer_size:
            raise APKParseError("signing block size mismatch")

    pairs = {}
    pos = 8
    end = len(block) - 24
    while pos + 12 <= end:
        pair_len = struct.unpack_from("<Q", block, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > end:
            raise APKParseError("bad signing block pair")
        pair_id = struct.unpack_from("<I", block, pos + 8)[0]
        pairs[pair_id] = block[pos + 12:pos + 8 + pair_len]
        pos += 8 + pair_len
    return pairs


def _length_prefixed(data, pos):
    if pos + 4 > len(data):
        raise APKParseError("short length prefix")
    n = struct.unpack_from("<I", data, pos)[0]
    start = pos + 4
    end = start + n
    if end > len(data):
        raise APKParseError("length prefix past end")
    return data[start:end], end


def _first_signer_cert(signer_block):
    """Get the first certificate DER from a v2/v3 signers block value."""
    signers, _ = _length_prefixed(signer_block, 0)
    signer, _ = _length_prefixed(signers, 0)
    signed_data, _ = _length_prefixed(signer, 0)
    digests, pos = _length_prefixed(signed_data, 0)
    certs, _ = _length_prefixed(signed_data, pos)
    cert, _ = _length_prefixed(certs, 0)
    if not cert:
        raise APKParseError("empty certificate")
    return cert


def _der_children(data, start, end):
    """Split a DER constructed value into its child TLV spans."""
    out = []
    pos = start
    while pos < end:
        if pos + 2 > end:
            raise APKParseError("short DER element")
        tag = data[pos]
        pos += 1
        length = data[pos]
        pos += 1
        if length & 0x80:
            n = length & 0x7F
            if n == 0 or pos + n > end:
                raise APKParseError("bad DER length")
            length = int.from_bytes(data[pos:pos + n], "big")
            pos += n
        if pos + length > end:
            raise APKParseError("DER element past end")
        out.append((tag, pos, pos + length))
        pos += length
    return out


def _cn_from_name(cert, name_start, name_end):
    names = []
    try:
        for tag, s, e in _der_children(cert, name_start, name_end):
            if tag != 0x31:  # SET
                continue
            for tag2, s2, e2 in _der_children(cert, s, e):
                if tag2 != 0x30:  # SEQUENCE
                    continue
                parts = _der_children(cert, s2, e2)
                if len(parts) >= 2 and parts[0][0] == 0x06:
                    oid = cert[parts[0][1]:parts[0][2]]
                    if oid == b"\x55\x04\x03":  # 2.5.4.3 commonName
                        val = cert[parts[1][1]:parts[1][2]]
                        names.append(val.decode("utf-8", errors="ignore"))
    except APKParseError:
        pass
    return names


def cert_names(cert_der):
    """Return (issuer_CNs, subject_CNs) from a DER X.509 certificate."""
    top = _der_children(cert_der, 0, len(cert_der))
    if not top or top[0][0] != 0x30:
        raise APKParseError("certificate is not a DER sequence")
    cert_body = _der_children(cert_der, top[0][1], top[0][2])
    if not cert_body or cert_body[0][0] != 0x30:
        raise APKParseError("certificate has no tbsCertificate")
    tbs = _der_children(cert_der, cert_body[0][1], cert_body[0][2])
    idx = 0
    if tbs and tbs[0][0] == 0xA0:  # optional version
        idx = 1
    # serial, signature, issuer, validity, subject
    if len(tbs) < idx + 5:
        raise APKParseError("tbsCertificate too short")
    issuer = tbs[idx + 2]
    subject = tbs[idx + 4]
    if issuer[0] != 0x30 or subject[0] != 0x30:
        raise APKParseError("bad issuer/subject")
    return (
        _cn_from_name(cert_der, issuer[1], issuer[2]),
        _cn_from_name(cert_der, subject[1], subject[2]),
    )


def parse_signing(apk_path):
    """Read APK signing info. Returns a dict. Never guesses."""
    pairs = _read_apk_sig_block(apk_path)
    v2 = bool(pairs and V2_BLOCK_ID in pairs)
    v3 = bool(pairs and (V3_BLOCK_ID in pairs or V31_BLOCK_ID in pairs))
    with zipfile.ZipFile(apk_path, "r") as z:
        names = z.namelist()
    upper = [n.upper() for n in names]
    has_sf = any(n.startswith("META-INF/") and n.endswith(".SF") for n in upper)
    has_block = any(
        n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in upper
    )
    v1 = has_sf and has_block

    result = {
        "v2": v2,
        "v3": v3,
        "v1": v1,
        "cert_sha256": None,
        "issuer_cns": [],
        "subject_cns": [],
        "debug_signed": False,
    }
    signer_block = None
    if v2:
        signer_block = pairs[V2_BLOCK_ID]
    elif v3:
        signer_block = pairs.get(V3_BLOCK_ID) or pairs.get(V31_BLOCK_ID)
    if signer_block:
        cert = _first_signer_cert(signer_block)
        result["cert_sha256"] = hashlib.sha256(cert).hexdigest()
        issuer_cns, subject_cns = cert_names(cert)
        result["issuer_cns"] = issuer_cns
        result["subject_cns"] = subject_cns
        result["debug_signed"] = any(
            cn.strip() == "Android Debug" for cn in issuer_cns + subject_cns
        )
    return result
